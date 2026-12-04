from http.server import HTTPServer, BaseHTTPRequestHandler
from urllib.parse import parse_qs, urlparse, quote, unquote
from http.cookies import SimpleCookie
import mysql.connector
import hashlib
import secrets
import html
import os
import re
import time

HOST = "127.0.0.1"
PORT = 5000

BASE_DIR = os.path.dirname(os.path.abspath(__file__))

sessions = {}

MAX_LOGIN_ATTEMPTS = 5
LOCKOUT_SECONDS = 30
REMEMBER_ME_SECONDS = 60 * 60 * 24 * 30  # 30 days

# MFA (one-time code printed in the terminal)
MFA_CODE_SECONDS = 300      # code is valid for 5 minutes
MFA_MAX_ATTEMPTS = 5        # wrong codes allowed before the login is cancelled

# token -> {user_id, username, created_at, remember_me, code, attempts, expires}
pending_mfa = {}

# "Remember me" devices: after a successful MFA, a browser that ticked
# "Remember me" is trusted for 30 days and is not sent a new code.
# token -> {user_id, expires}
trusted_devices = {}

CLEAR_PENDING_COOKIE = ("Set-Cookie", "mfa_pending=; Path=/; Max-Age=0; HttpOnly; SameSite=Lax")

# Friendly names for audit events (shown on the dashboard)
EVENT_LABELS = {
    "REGISTER": "Account created",
    "REGISTER_FAILED": "Account creation failed",
    "LOGIN_SUCCESS": "Signed in",
    "LOGIN_FAILED": "Failed sign-in",
    "LOGIN_BLOCKED": "Sign-in blocked (lockout)",
    "ACCOUNT_LOCKED": "Lockout started",
    "MFA_CODE_SENT": "Verification code issued",
    "MFA_FAILED": "Wrong verification code",
    "MFA_LOCKED": "Verification cancelled",
    "LOGOUT": "Signed out",
}

login_attempt_state = {
    "failed_attempts": 0,
    "locked_until": 0
}


def get_db_connection():
    return mysql.connector.connect(
        host="localhost",
        user="root",
        password="root",
        database="login_system"
    )


def write_audit_log(event_type, username=None, user_id=None, details=None,
                    ip=None, user_agent=None):
    """Save one row in the audit_log table. Never lets a logging error break the app."""
    db = None
    cursor = None
    try:
        db = get_db_connection()
        cursor = db.cursor()
        cursor.execute(
            "INSERT INTO audit_log (user_id, username, event_type, details, ip_address, user_agent) "
            "VALUES (%s, %s, %s, %s, %s, %s)",
            (
                user_id,
                username[:50] if username else None,
                event_type,
                details[:255] if details else None,
                ip,
                user_agent[:255] if user_agent else None
            )
        )
        db.commit()
    except mysql.connector.Error as error:
        print("Audit log error:", error)
    finally:
        if cursor:
            cursor.close()
        if db and db.is_connected():
            db.close()


def get_recent_activity(user_id, limit=10):
    rows = []
    db = None
    cursor = None
    try:
        db = get_db_connection()
        cursor = db.cursor(dictionary=True)
        cursor.execute(
            "SELECT event_time, event_type, details FROM audit_log "
            "WHERE user_id = %s ORDER BY log_id DESC LIMIT %s",
            (user_id, limit)
        )
        rows = cursor.fetchall()
    except mysql.connector.Error as error:
        print("Audit log error:", error)
    finally:
        if cursor:
            cursor.close()
        if db and db.is_connected():
            db.close()
    return rows


def verify_password(password, stored_password):
    try:
        salt, stored_hash = stored_password.split("$")
        new_hash = hashlib.pbkdf2_hmac(
            "sha256",
            password.encode("utf-8"),
            salt.encode("utf-8"),
            600000
        ).hex()
        return secrets.compare_digest(new_hash, stored_hash)
    except (ValueError, AttributeError):
        return False


def hash_password(password):
    salt = secrets.token_hex(16)
    hashed = hashlib.pbkdf2_hmac(
        "sha256",
        password.encode("utf-8"),
        salt.encode("utf-8"),
        600000
    ).hex()
    return salt + "$" + hashed


def load_page(filename, **values):
    path = os.path.join(BASE_DIR, filename)
    with open(path, "r", encoding="utf-8") as file:
        content = file.read()

    for key, value in values.items():
        content = content.replace("{{" + key + "}}", str(value))

    return content


def message_box(message):
    if not message:
        return ""
    return f'<div class="login-error">{html.escape(message)}</div>'


class LoginHandler(BaseHTTPRequestHandler):

    def send_html(self, content, status=200, headers=None):
        data = content.encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "text/html; charset=utf-8")
        self.send_header("Content-Length", str(len(data)))

        if headers:
            for item in headers:
                if isinstance(item, tuple):
                    self.send_header(item[0], item[1])
                else:
                    self.send_header(item, headers[item])

        self.end_headers()
        self.wfile.write(data)

    def redirect(self, location, headers=None):
        self.send_response(303)
        self.send_header("Location", location)

        if headers:
            for item in headers:
                if isinstance(item, tuple):
                    self.send_header(item[0], item[1])
                else:
                    self.send_header(item, headers[item])

        self.end_headers()

    def log_event(self, event_type, username=None, user_id=None, details=None):
        write_audit_log(
            event_type, username, user_id, details,
            self.client_address[0],
            self.headers.get("User-Agent", "")
        )

    def do_GET(self):
        path = urlparse(self.path).path

        if path == "/style.css":
            try:
                with open(os.path.join(BASE_DIR, "style.css"), "rb") as file:
                    data = file.read()

                self.send_response(200)
                self.send_header("Content-Type", "text/css; charset=utf-8")
                self.send_header("Content-Length", str(len(data)))
                self.end_headers()
                self.wfile.write(data)
            except FileNotFoundError:
                self.send_error(404, "CSS not found")
            return

        if path == "/":
            token = self.get_cookie("session")
            if token and token in sessions:
                self.redirect("/dashboard")
                return

            remembered_user = self.get_remembered_username()
            now = time.monotonic()

            if now < login_attempt_state["locked_until"]:
                remaining = max(1, int(login_attempt_state["locked_until"] - now + 0.999))
                self.show_auth_page(
                    "Too many failed attempts.",
                    active_tab="login",
                    username=remembered_user,
                    remember_checked=bool(remembered_user),
                    lock_seconds=remaining
                )
                return

            self.show_auth_page(
                username=remembered_user,
                remember_checked=bool(remembered_user)
            )
            return

        if path == "/mfa":
            if self.get_pending() is None:
                self.redirect("/", [CLEAR_PENDING_COOKIE])
                return
            self.show_mfa_page()
            return

        if path == "/dashboard":
            token = self.get_cookie("session")
            if not token or token not in sessions:
                self.redirect("/")
                return
            self.show_dashboard(sessions[token])
            return

        if path == "/logout":
            token = self.get_cookie("session")
            if token:
                user = sessions.pop(token, None)
                if user:
                    self.log_event("LOGOUT", user["username"], user["user_id"], "User signed out")

            pending_token = self.get_cookie("mfa_pending")
            if pending_token:
                pending_mfa.pop(pending_token, None)

            self.redirect("/", [
                ("Set-Cookie", "session=; Path=/; Max-Age=0; HttpOnly; SameSite=Lax"),
                CLEAR_PENDING_COOKIE
            ])
            return

        self.send_error(404)

    def do_POST(self):
        path = urlparse(self.path).path

        if path not in ("/login", "/register", "/mfa"):
            self.send_error(404)
            return

        length = int(self.headers.get("Content-Length", 0))
        if length > 10000:
            self.send_error(413)
            return

        body = self.rfile.read(length).decode("utf-8")
        form = parse_qs(body, keep_blank_values=True)

        username = form.get("username", [""])[0].strip()
        password = form.get("password", [""])[0]

        if path == "/login":
            remember_me = "remember_me" in form
            self.handle_login(username, password, remember_me)
        elif path == "/register":
            confirm = form.get("confirm_password", [""])[0]
            self.handle_register(username, password, confirm)
        elif path == "/mfa":
            self.handle_mfa_verify(form.get("code", [""])[0].strip())

    def handle_login(self, username, password, remember_me=False):
        now = time.monotonic()

        # Block login attempts while the 30-second lockout is active.
        if now < login_attempt_state["locked_until"]:
            remaining = max(1, int(login_attempt_state["locked_until"] - now + 0.999))
            self.log_event("LOGIN_BLOCKED", username, None, "Attempt while locked out")
            self.show_auth_page(
                "Too many failed attempts.",
                active_tab="login",
                username=username,
                remember_checked=remember_me,
                lock_seconds=remaining
            )
            return

        # Reset the counter after the lockout period has expired.
        if login_attempt_state["locked_until"] and now >= login_attempt_state["locked_until"]:
            login_attempt_state["failed_attempts"] = 0
            login_attempt_state["locked_until"] = 0

        if not username or not password:
            self.show_auth_page(
                "Please enter your username and password.",
                active_tab="login",
                username=username,
                remember_checked=remember_me
            )
            return

        db = None
        cursor = None

        try:
            db = get_db_connection()
            cursor = db.cursor(dictionary=True)

            cursor.execute(
                "SELECT user_id, username, password, created_at FROM users WHERE username = %s",
                (username,)
            )
            user = cursor.fetchone()

            if user and verify_password(password, user["password"]):
                login_attempt_state["failed_attempts"] = 0
                login_attempt_state["locked_until"] = 0

                if remember_me and self.is_trusted_device(user["user_id"]):
                    # Remembered device: password was enough, no new code
                    self.complete_login({
                        "user_id": user["user_id"],
                        "username": user["username"],
                        "created_at": str(user["created_at"]),
                        "remember_me": True,
                        "method": "Trusted device, MFA skipped"
                    })
                else:
                    # Password OK -> second step: code printed in the terminal
                    self.start_mfa_challenge(user, remember_me)
            else:
                login_attempt_state["failed_attempts"] += 1
                self.log_event(
                    "LOGIN_FAILED", username,
                    user["user_id"] if user else None,
                    "Invalid username or password"
                )

                if login_attempt_state["failed_attempts"] >= MAX_LOGIN_ATTEMPTS:
                    login_attempt_state["locked_until"] = time.monotonic() + LOCKOUT_SECONDS
                    self.log_event(
                        "ACCOUNT_LOCKED", username, user["user_id"] if user else None,
                        f"{MAX_LOGIN_ATTEMPTS} failed attempts, locked for {LOCKOUT_SECONDS}s"
                    )
                    self.show_auth_page(
                        "Too many failed attempts.",
                        active_tab="login",
                        username=username,
                        remember_checked=remember_me,
                        lock_seconds=LOCKOUT_SECONDS
                    )
                else:
                    remaining_attempts = MAX_LOGIN_ATTEMPTS - login_attempt_state["failed_attempts"]
                    self.show_auth_page(
                        f"Invalid username or password! {remaining_attempts} attempt(s) remaining.",
                        active_tab="login",
                        username=username,
                        remember_checked=remember_me
                    )

        except mysql.connector.Error as error:
            print("Database error:", error)
            self.show_auth_page(
                "Unable to connect to the database.",
                active_tab="login",
                username=username,
                remember_checked=remember_me
            )

        finally:
            if cursor:
                cursor.close()
            if db and db.is_connected():
                db.close()

    def handle_register(self, username, password, confirm):
        if not username or not password or not confirm:
            self.show_auth_page("All fields are required.", active_tab="register")
            return

        if len(username) < 3 or len(username) > 50:
            self.show_auth_page("Username must be between 3 and 50 characters.", active_tab="register")
            return

        if len(password) < 8:
            self.show_auth_page("Password must be at least 8 characters.", active_tab="register")
            return

        if not re.search(r"[A-Z]", password):
            self.show_auth_page("Password must contain at least one uppercase letter.", active_tab="register")
            return

        if not re.search(r"\d", password):
            self.show_auth_page("Password must contain at least one digit.", active_tab="register")
            return

        if not re.search(r"[a-z]", password):
            self.show_auth_page("Password must contain at least one lowercase letter.", active_tab="register")
            return

        if not re.search(r"[^A-Za-z0-9]", password):
            self.show_auth_page("Password must contain at least one special character.", active_tab="register")
            return

        if password != confirm:
            self.show_auth_page("Passwords do not match.", active_tab="register")
            return

        db = None
        cursor = None

        try:
            db = get_db_connection()
            cursor = db.cursor(dictionary=True)

            cursor.execute("SELECT user_id FROM users WHERE username = %s", (username,))
            if cursor.fetchone():
                self.log_event("REGISTER_FAILED", username, None, "Username already taken")
                self.show_auth_page("Username is already taken.", active_tab="register")
                return

            hashed_pw = hash_password(password)
            cursor.execute(
                "INSERT INTO users (username, password) VALUES (%s, %s)",
                (username, hashed_pw)
            )
            db.commit()

            new_user_id = cursor.lastrowid
            cursor.execute("SELECT created_at FROM users WHERE user_id = %s", (new_user_id,))
            row = cursor.fetchone()

            self.log_event("REGISTER", username, new_user_id, "New account created")
            self.start_mfa_challenge({
                "user_id": new_user_id,
                "username": username,
                "created_at": row["created_at"] if row else ""
            }, False)

        except mysql.connector.Error as error:
            print("Database error:", error)
            self.show_auth_page("Unable to connect to the database.", active_tab="register")

        finally:
            if cursor:
                cursor.close()
            if db and db.is_connected():
                db.close()

    # ------------------------------------------------------------ MFA (code in terminal)
    def start_mfa_challenge(self, user, remember_me):
        now = time.monotonic()
        for key in [k for k, v in pending_mfa.items() if v["expires"] < now]:
            pending_mfa.pop(key, None)

        code = str(secrets.randbelow(1000000)).zfill(6)
        token = secrets.token_urlsafe(32)
        pending_mfa[token] = {
            "user_id": user["user_id"],
            "username": user["username"],
            "created_at": str(user["created_at"]),
            "remember_me": remember_me,
            "code": code,
            "attempts": 0,
            "expires": now + MFA_CODE_SECONDS
        }

        self.log_event("MFA_CODE_SENT", user["username"], user["user_id"],
                       "6-digit code printed in server terminal")

        # "Send" the code: print it in the server terminal
        print("\n" + "=" * 40, flush=True)
        print(f"  MFA CODE for {user['username']}: {code}", flush=True)
        print(f"  (valid for {MFA_CODE_SECONDS // 60} minutes)", flush=True)
        print("=" * 40 + "\n", flush=True)

        self.redirect("/mfa", [
            ("Set-Cookie",
             f"mfa_pending={token}; Path=/; Max-Age={MFA_CODE_SECONDS}; HttpOnly; SameSite=Lax")
        ])

    def get_pending(self):
        token = self.get_cookie("mfa_pending")
        pending = pending_mfa.get(token) if token else None
        if pending and time.monotonic() > pending["expires"]:
            pending_mfa.pop(token, None)
            return None
        return pending

    def handle_mfa_verify(self, code):
        token = self.get_cookie("mfa_pending")
        pending = self.get_pending()
        if not pending:
            self.redirect("/", [CLEAR_PENDING_COOKIE])
            return

        if secrets.compare_digest(code, pending["code"]):
            pending_mfa.pop(token, None)   # one-time use
            self.complete_login(pending)
            return

        pending["attempts"] += 1
        self.log_event(
            "MFA_FAILED", pending["username"], pending["user_id"],
            f"Wrong code (attempt {pending['attempts']} of {MFA_MAX_ATTEMPTS})"
        )
        if pending["attempts"] >= MFA_MAX_ATTEMPTS:
            pending_mfa.pop(token, None)
            self.log_event("MFA_LOCKED", pending["username"], pending["user_id"],
                           "Too many wrong codes, login cancelled")
            self.show_auth_page(
                "Too many incorrect codes. Please sign in again.",
                active_tab="login",
                username=pending["username"]
            )
            return

        left = MFA_MAX_ATTEMPTS - pending["attempts"]
        self.show_mfa_page(f"Invalid code. {left} attempt(s) remaining.")

    def show_mfa_page(self, message=""):
        self.send_html(load_page("mfa.html", MESSAGE=message_box(message)))

    def is_trusted_device(self, user_id):
        token = self.get_cookie("trusted_device")
        info = trusted_devices.get(token) if token else None
        if not info:
            return False
        if time.monotonic() > info["expires"]:
            trusted_devices.pop(token, None)
            return False
        return info["user_id"] == user_id

    def complete_login(self, pending):
        token = secrets.token_urlsafe(32)
        sessions[token] = {
            "user_id": pending["user_id"],
            "username": pending["username"],
            "created_at": pending["created_at"]
        }

        details = pending.get("method", "MFA verified")
        if pending["remember_me"]:
            details += ", Remember me"
        self.log_event("LOGIN_SUCCESS", pending["username"], pending["user_id"], details)

        # Clean up expired trusted devices and drop this browser's old token
        now = time.monotonic()
        for key in [k for k, v in trusted_devices.items() if v["expires"] < now]:
            trusted_devices.pop(key, None)
        old_trusted = self.get_cookie("trusted_device")
        if old_trusted:
            trusted_devices.pop(old_trusted, None)

        cookies = [CLEAR_PENDING_COOKIE]
        if pending["remember_me"]:
            trusted_token = secrets.token_urlsafe(32)
            trusted_devices[trusted_token] = {
                "user_id": pending["user_id"],
                "expires": now + REMEMBER_ME_SECONDS
            }
            cookies.append((
                "Set-Cookie",
                f"session={token}; Path=/; Max-Age={REMEMBER_ME_SECONDS}; HttpOnly; SameSite=Lax"
            ))
            cookies.append((
                "Set-Cookie",
                f"remember_username={quote(pending['username'])}; Path=/; Max-Age={REMEMBER_ME_SECONDS}; HttpOnly; SameSite=Lax"
            ))
            cookies.append((
                "Set-Cookie",
                f"trusted_device={trusted_token}; Path=/; Max-Age={REMEMBER_ME_SECONDS}; HttpOnly; SameSite=Lax"
            ))
        else:
            cookies.append((
                "Set-Cookie",
                f"session={token}; Path=/; HttpOnly; SameSite=Lax"
            ))
            cookies.append((
                "Set-Cookie",
                "remember_username=; Path=/; Max-Age=0; HttpOnly; SameSite=Lax"
            ))
            cookies.append((
                "Set-Cookie",
                "trusted_device=; Path=/; Max-Age=0; HttpOnly; SameSite=Lax"
            ))

        self.redirect("/dashboard", cookies)

    def get_cookie(self, name):
        cookie = SimpleCookie()
        cookie.load(self.headers.get("Cookie", ""))
        if name in cookie:
            return cookie[name].value
        return None

    def get_remembered_username(self):
        value = self.get_cookie("remember_username")
        return unquote(value) if value else ""

    def show_auth_page(self, message="", is_notice=False, active_tab="login",
                       username="", remember_checked=False, lock_seconds=0):
        is_register = (active_tab == "register")
        lock_seconds = max(0, int(lock_seconds))
        login_disabled = "disabled" if (lock_seconds > 0 and not is_register) else ""

        msg_html = ""
        if lock_seconds > 0 and not is_register:
            escaped_msg = html.escape(message or "Too many failed attempts.")
            msg_html = (
                f'<div id="authAlertBox" class="login-error" data-seconds="{lock_seconds}">'
                f'{escaped_msg} Please try again in '
                f'<strong><span id="countdown">{lock_seconds}</span>s</strong>.'
                f'</div>'
            )
        elif message:
            css_class = "login-notice" if is_notice else "login-error"
            msg_html = f'<div id="authAlertBox" class="{css_class}">{html.escape(message)}</div>'

        page = load_page(
            "login.html",
            MESSAGE=msg_html,
            LOGIN_DISABLED=login_disabled,
            USERNAME=html.escape(username, quote=True),
            REMEMBER_CHECKED="checked" if remember_checked else "",
            LOGIN_TAB_ACTIVE="" if is_register else "active",
            REGISTER_TAB_ACTIVE="active" if is_register else "",
            LOGIN_FORM_CLASS="hidden" if is_register else "",
            REGISTER_FORM_CLASS="" if is_register else "hidden"
        )
        self.send_html(page)

    def show_dashboard(self, user):
        rows = get_recent_activity(user["user_id"])
        if rows:
            body = "".join(
                "<tr><td>{}</td><td>{}</td><td>{}</td></tr>".format(
                    html.escape(str(r["event_time"])),
                    html.escape(EVENT_LABELS.get(r["event_type"], r["event_type"])),
                    html.escape(r["details"] or "")
                )
                for r in rows
            )
            activity = (
                '<div class="activity-section"><h3>Recent activity</h3>'
                '<div class="activity-scroll"><table class="activity-table">'
                '<thead><tr><th>Time</th><th>Event</th><th>Details</th></tr></thead>'
                '<tbody>' + body + '</tbody></table></div></div>'
            )
        else:
            activity = ""

        page = load_page(
            "dashboard.html",
            ACTIVITY=activity,
            USER_ID=html.escape(str(user["user_id"])),
            USERNAME=html.escape(user["username"]),
            CREATED_AT=html.escape(user["created_at"])
        )
        self.send_html(page)


if __name__ == "__main__":
    server = HTTPServer((HOST, PORT), LoginHandler)

    print("================================")
    print("       LOGIN SYSTEM")
    print("================================")
    print("Server running at:")
    print("http://127.0.0.1:5000")
    print("Press CTRL + C to stop.")
    print("================================")

    try:
        server.serve_forever()
    except KeyboardInterrupt:
        print("\nServer stopped.")
        server.server_close()