"""Portal SIM Aliado Seguro - login with two factors: password (step 1) + TOTP code (step 2).

Session stages (kept in the signed cookie, always rebuilt with session.clear()):
  enroll        -> registered, must confirm the authenticator app once
  pending_2fa   -> password OK, second factor still missing (NO access to /panel)
  authenticated -> both factors verified
"""
import hashlib
import hmac
import logging
import os
import secrets
import sqlite3
import time
from functools import wraps
from types import SimpleNamespace

import segno
from cryptography.fernet import Fernet
from flask import (Flask, abort, flash, g, redirect, render_template, request,
                   session, url_for)
from werkzeug.middleware.proxy_fix import ProxyFix
from werkzeug.security import check_password_hash, generate_password_hash

import portal
import totp

PENDING_TTL = 300        # seconds the user has to finish step 2
IDLE_TTL = 1800          # authenticated session expires after 30 min without activity
MAX_FAILS = 5            # wrong codes/passwords before lock (per account)
LOCK_SECONDS = 300
IP_MAX_FAILS = 20        # failed attempts per IP inside IP_WINDOW seconds (all accounts)
IP_WINDOW = 300
RECOVERY_CODES = 10
FAIL_EVENTS = ("login_fail", "2fa_fail", "enroll_code_fail", "recovery_fail", "reauth_fail",
               "alert_auth_fail")
ROLES = ("client_admin", "client_reader", "consultant", "forensic", "sim_admin")
STAFF = ("consultant", "forensic", "sim_admin")
CLIENT = ("client_admin", "client_reader")
UPLOAD_ENDPOINTS = ("deliverable_new", "custody_new", "custody_verify")
LOG = logging.getLogger("sim.portal")
DUMMY_HASH = generate_password_hash("dummy-for-timing")


def token():
    return os.urandom(16).hex()


def recovery_hash(code):
    return hashlib.sha256(code.replace("-", "").upper().encode()).hexdigest()


def new_recovery_code():
    raw = secrets.token_hex(5).upper()          # 40 bits, shown as XXXXX-XXXXX
    return f"{raw[:5]}-{raw[5:]}"


def load_secret(env_name, filename, production, make):
    """Secrets come from the environment in production; dev falls back to a local file."""
    value = os.environ.get(env_name)
    if value:
        return value
    if production:
        raise RuntimeError(f"{env_name} is required when SIM_ENV=production")
    path = os.path.join(os.path.dirname(os.path.abspath(__file__)), filename)
    if not os.path.exists(path):
        with open(path, "w") as f:
            f.write(make())
    with open(path) as f:
        return f.read().strip()


def create_app(db_path=None, clock=time.time):
    production = os.environ.get("SIM_ENV") == "production"
    app = Flask(__name__)
    app.secret_key = load_secret("SIM_SECRET_KEY", "session.key", production,
                                 lambda: os.urandom(32).hex())
    vault = Fernet(load_secret("SIM_ENC_KEY", "enc.key", production,
                               lambda: Fernet.generate_key().decode()).encode())
    db_path = db_path or os.environ.get("SIM_DB", "2fa.db")
    app.config.update(
        SESSION_COOKIE_HTTPONLY=True, SESSION_COOKIE_SAMESITE="Lax",
        SESSION_COOKIE_SECURE=production,
        SESSION_COOKIE_NAME="__Host-sim" if production else "session",
        MAX_CONTENT_LENGTH=portal.MAX_UPLOAD,
        DB_PATH=db_path,
        ALLOW_REGISTRATION=os.environ.get("SIM_ALLOW_REGISTRATION", "0" if production else "1") == "1")
    proxies = int(os.environ.get("SIM_TRUSTED_PROXIES", "0"))
    if proxies:                                  # real client IP behind the reverse proxy
        app.wsgi_app = ProxyFix(app.wsgi_app, x_for=proxies, x_proto=proxies, x_host=proxies)
    app.clock = clock

    # ---------- database ----------
    def db():
        if "db" not in g:
            g.db = sqlite3.connect(app.config["DB_PATH"])
            g.db.row_factory = sqlite3.Row
        return g.db

    @app.teardown_appcontext
    def close_db(_):
        d = g.pop("db", None)
        if d:
            d.close()

    c = sqlite3.connect(db_path)
    with c:
        c.executescript("""
        CREATE TABLE IF NOT EXISTS users(
          id INTEGER PRIMARY KEY, username TEXT UNIQUE NOT NULL, pw_hash TEXT NOT NULL,
          totp_seed TEXT NOT NULL, totp_confirmed INTEGER NOT NULL DEFAULT 0,
          last_step INTEGER NOT NULL DEFAULT 0,
          fails INTEGER NOT NULL DEFAULT 0, locked_until REAL NOT NULL DEFAULT 0);
        CREATE TABLE IF NOT EXISTS audit(
          id INTEGER PRIMARY KEY, ts REAL NOT NULL, username TEXT, event TEXT NOT NULL,
          ip TEXT, detail TEXT);
        CREATE INDEX IF NOT EXISTS audit_ip ON audit(ip, ts);
        CREATE TABLE IF NOT EXISTS recovery(
          id INTEGER PRIMARY KEY, user_id INTEGER NOT NULL REFERENCES users(id),
          code_hash TEXT NOT NULL, used INTEGER NOT NULL DEFAULT 0);
        """)
    c.close()

    portal.init_schema(db_path)

    def new_seed_token():
        """TOTP seeds are encrypted at rest (Fernet); users.totp_seed holds the token."""
        return vault.encrypt(totp.new_seed().encode()).decode()

    def seed_of(u):
        return vault.decrypt(u["totp_seed"].encode()).decode()

    def issue_recovery_codes(user_id):
        codes = [new_recovery_code() for _ in range(RECOVERY_CODES)]
        db().execute("DELETE FROM recovery WHERE user_id=?", (user_id,))
        db().executemany("INSERT INTO recovery(user_id,code_hash) VALUES(?,?)",
                         [(user_id, recovery_hash(c)) for c in codes])
        db().commit()
        return codes

    def log(event, username=None, detail=""):
        """Forensic trail: every security-relevant event is recorded."""
        db().execute("INSERT INTO audit(ts,username,event,ip,detail) VALUES(?,?,?,?,?)",
                     (app.clock(), username, event, request.remote_addr, detail))
        db().commit()
        LOG.info("event=%s user=%s ip=%s %s", event, username, request.remote_addr, detail)

    # ---------- session helpers ----------
    def start_stage(stage, user_id):
        session.clear()                      # fresh session content: prevents fixation
        session.update(stage=stage, uid=user_id, t=app.clock(), csrf=token())

    def current_user():
        uid = session.get("uid")
        return db().execute("SELECT * FROM users WHERE id=?", (uid,)).fetchone() if uid else None

    def require_stage(stage):
        def deco(f):
            @wraps(f)
            def wrapper(*a, **kw):
                if session.get("stage") != stage or current_user() is None:
                    log("blocked_access", detail=f"{request.path} stage={session.get('stage')}")
                    flash("Debes completar la autenticación en orden.", "error")
                    return redirect(url_for("login"))
                if stage != "authenticated" and app.clock() - session["t"] > PENDING_TTL:
                    log("pending_expired", current_user()["username"])
                    session.clear()
                    flash("La verificación expiró, inicia sesión de nuevo.", "error")
                    return redirect(url_for("login"))
                if stage == "authenticated":
                    if app.clock() - session["t"] > IDLE_TTL:
                        log("session_idle_expired", current_user()["username"])
                        session.clear()
                        flash("Sesión cerrada por inactividad.", "error")
                        return redirect(url_for("login"))
                    session["t"] = app.clock()
                    if current_user()["must_change"] and request.endpoint not in ("password", "logout"):
                        flash("Debes cambiar tu contraseña inicial.", "error")
                        return redirect(url_for("password"))
                return f(*a, **kw)
            return wrapper
        return deco

    @app.before_request
    def csrf_protect():
        if request.method == "POST" and request.endpoint == "api_alerts":
            return                              # machine API: Bearer token, no cookie session
        if request.method == "POST":
            if request.endpoint not in UPLOAD_ENDPOINTS and (request.content_length or 0) > 16 * 1024:
                abort(413)
            expected = session.get("csrf", "")
            if not expected or not hmac.compare_digest(expected, request.form.get("csrf", "")):
                abort(400, "CSRF token invalido")

    @app.before_request
    def ip_throttle():
        if request.method == "POST" and request.endpoint in ("login", "verify", "enroll", "recover",
                                                             "api_alerts"):
            marks = ",".join("?" * len(FAIL_EVENTS))
            n = db().execute(
                f"SELECT COUNT(*) FROM audit WHERE ip=? AND ts>? AND event IN ({marks})",
                (request.remote_addr, app.clock() - IP_WINDOW, *FAIL_EVENTS)).fetchone()[0]
            if n >= IP_MAX_FAILS:
                log("ip_throttled", detail=f"{n} failures")
                abort(429)

    @app.context_processor
    def inject_csrf():
        if "csrf" not in session:
            session["csrf"] = token()
        me = current_user() if session.get("stage") == "authenticated" else None
        return {"csrf": session["csrf"], "me": me}

    @app.template_filter("dt")
    def fmt_dt(ts):
        return portal.fmt_dt(ts)

    def require_auth(*roles):
        """Authenticated (both factors) and, when given, one of `roles`."""
        def deco(f):
            def checked(*a, **kw):
                u = current_user()
                if roles and u["role"] not in roles:
                    log("forbidden", u["username"], f"{request.path} role={u['role']}")
                    abort(403)
                return f(*a, **kw)
            checked.__name__ = f.__name__
            return require_stage("authenticated")(checked)
        return deco

    def locked(u):
        return u["locked_until"] > app.clock()

    def register_fail(u, event):
        fails = u["fails"] + 1
        until = app.clock() + LOCK_SECONDS if fails >= MAX_FAILS else 0
        db().execute("UPDATE users SET fails=?, locked_until=? WHERE id=?",
                     (0 if until else fails, until, u["id"]))
        db().commit()
        log(event, u["username"], f"fails={fails}")
        if until:
            log("account_locked", u["username"], f"{LOCK_SECONDS}s")

    def create_user(username, password, role="client_reader", client_id=None, must_change=False):
        """Used by manage.py, the admin screen and the tests. Raises sqlite3.IntegrityError if taken."""
        con = sqlite3.connect(db_path)
        try:
            with con:
                cur = con.execute(
                    "INSERT INTO users(username,pw_hash,totp_seed,role,client_id,must_change) "
                    "VALUES(?,?,?,?,?,?)",
                    (username, generate_password_hash(password), new_seed_token(), role, client_id,
                     int(must_change)))
            return cur.lastrowid
        finally:
            con.close()

    app.create_user = create_user
    app.new_seed_token = new_seed_token
    app.vault = vault

    @app.route("/password", methods=["GET", "POST"])
    @require_auth()
    def password():
        u = current_user()
        if request.method == "POST":
            new = request.form.get("new", "")
            if not check_password_hash(u["pw_hash"], request.form.get("current", "")):
                register_fail(u, "reauth_fail")
                flash("Contraseña actual incorrecta.", "error")
            elif len(new) < 12:
                flash("La nueva contraseña debe tener al menos 12 caracteres.", "error")
            elif new == request.form.get("current", ""):
                flash("La nueva contraseña debe ser distinta.", "error")
            else:
                db().execute("UPDATE users SET pw_hash=?,must_change=0 WHERE id=?",
                             (generate_password_hash(new), u["id"]))
                db().commit()
                log("password_changed", u["username"])
                start_stage("authenticated", u["id"])      # new session id/csrf after a credential change
                flash("Contraseña actualizada.", "ok")
                return redirect(url_for("panel"))
        return render_template("password.html")

    # ---------- routes ----------
    @app.get("/")
    def index():
        return redirect(url_for("panel" if session.get("stage") == "authenticated" else "login"))

    @app.route("/register", methods=["GET", "POST"])
    def register():
        if not app.config["ALLOW_REGISTRATION"]:
            abort(404)
        if request.method == "POST":
            username = request.form.get("username", "").strip()
            password = request.form.get("password", "")
            if not (3 <= len(username) <= 32 and username.replace("_", "").isalnum()):
                flash("Usuario: 3-32 caracteres, letras, numeros o _.", "error")
            elif len(password) < 10:
                flash("La contrasena debe tener al menos 10 caracteres.", "error")
            else:
                try:
                    cur = db().execute(
                        "INSERT INTO users(username,pw_hash,totp_seed) VALUES(?,?,?)",
                        (username, generate_password_hash(password), new_seed_token()))
                    db().commit()
                except sqlite3.IntegrityError:
                    flash("Ese usuario ya existe.", "error")
                else:
                    log("register", username)
                    start_stage("enroll", cur.lastrowid)
                    return redirect(url_for("enroll"))
        return render_template("register.html")

    @app.route("/login", methods=["GET", "POST"])
    def login():
        if request.method == "POST":
            username = request.form.get("username", "").strip()
            password = request.form.get("password", "")
            u = db().execute("SELECT * FROM users WHERE username=?", (username,)).fetchone()
            if u is None:
                check_password_hash(DUMMY_HASH, password)     # similar timing for unknown users
                log("login_fail", username, "unknown user")
            elif locked(u):
                log("login_locked", username)
                flash("Cuenta bloqueada temporalmente. Intenta mas tarde.", "error")
                return render_template("login.html")
            elif check_password_hash(u["pw_hash"], password):
                log("password_ok", username)
                start_stage("pending_2fa" if u["totp_confirmed"] else "enroll", u["id"])
                return redirect(url_for("verify" if u["totp_confirmed"] else "enroll"))
            else:
                register_fail(u, "login_fail")
            flash("Usuario o contrasena incorrectos.", "error")   # same message in both cases
        return render_template("login.html")

    @app.route("/enroll", methods=["GET", "POST"])
    @require_stage("enroll")
    def enroll():
        u = current_user()
        if request.method == "POST":
            step = totp.verify(seed_of(u), request.form.get("code", "").strip(),
                               app.clock(), u["last_step"])
            if step:
                db().execute("UPDATE users SET totp_confirmed=1,last_step=? WHERE id=?",
                             (step, u["id"]))
                db().commit()
                codes = issue_recovery_codes(u["id"])
                log("2fa_enrolled", u["username"])
                start_stage("authenticated", u["id"])
                return render_template("recovery.html", codes=codes)
            register_fail(u, "enroll_code_fail")
            flash("Codigo incorrecto.", "error")
        seed = seed_of(u)
        qr = segno.make(totp.provisioning_uri(seed, u["username"])).svg_inline(
            scale=5, dark="#0b1220", light="#ffffff")
        return render_template("enroll.html", qr=qr, seed=seed)

    @app.route("/verify", methods=["GET", "POST"])
    @require_stage("pending_2fa")
    def verify():
        u = current_user()
        if request.method == "POST":
            if locked(u):
                log("verify_locked", u["username"])
                session.clear()
                flash("Cuenta bloqueada temporalmente. Intenta mas tarde.", "error")
                return redirect(url_for("login"))
            step = totp.verify(seed_of(u), request.form.get("code", "").strip(),
                               app.clock(), u["last_step"])
            if step:
                db().execute("UPDATE users SET last_step=?,fails=0 WHERE id=?", (step, u["id"]))
                db().commit()
                log("2fa_ok", u["username"])
                start_stage("authenticated", u["id"])
                return redirect(url_for("panel"))
            register_fail(u, "2fa_fail")
            flash("Codigo incorrecto, expirado o ya usado.", "error")
            if locked(db().execute("SELECT * FROM users WHERE id=?", (u["id"],)).fetchone()):
                session.clear()
                return redirect(url_for("login"))
        return render_template("verify.html", username=u["username"])

    @app.route("/recover", methods=["GET", "POST"])
    @require_stage("pending_2fa")
    def recover():
        """Second factor fallback: a single-use recovery code (lost phone)."""
        u = current_user()
        if request.method == "POST":
            if locked(u):
                log("verify_locked", u["username"])
                session.clear()
                flash("Cuenta bloqueada temporalmente. Intenta mas tarde.", "error")
                return redirect(url_for("login"))
            cur = db().execute("UPDATE recovery SET used=1 WHERE user_id=? AND code_hash=? AND used=0",
                               (u["id"], recovery_hash(request.form.get("code", "").strip())))
            db().commit()
            if cur.rowcount == 1:                      # atomic: a code can be spent only once
                db().execute("UPDATE users SET fails=0 WHERE id=?", (u["id"],))
                db().commit()
                log("recovery_used", u["username"])
                start_stage("authenticated", u["id"])
                return redirect(url_for("panel"))
            register_fail(u, "recovery_fail")
            flash("Codigo de recuperacion invalido o ya usado.", "error")
            if locked(db().execute("SELECT * FROM users WHERE id=?", (u["id"],)).fetchone()):
                session.clear()
                return redirect(url_for("login"))
        return render_template("recover.html")

    @app.get("/healthz")
    def healthz():
        db().execute("SELECT 1")
        return {"status": "ok"}

    @app.get("/panel")
    @require_stage("authenticated")
    def panel():
        u = current_user()
        events = db().execute("SELECT * FROM audit WHERE username=? OR username IS NULL "
                              "ORDER BY id DESC LIMIT 25", (u["username"],)).fetchall()
        left = db().execute("SELECT COUNT(*) FROM recovery WHERE user_id=? AND used=0",
                            (u["id"],)).fetchone()[0]
        return render_template("panel.html", username=u["username"], events=events,
                               recovery_left=left, stats=portal.dashboard(db(), u))

    @app.post("/logout")
    def logout():
        u = current_user()
        log("logout", u["username"] if u else None)
        session.clear()
        return redirect(url_for("login"))

    @app.after_request
    def headers(resp):
        resp.headers["Cache-Control"] = "no-store"
        resp.headers["X-Frame-Options"] = "DENY"
        resp.headers["X-Content-Type-Options"] = "nosniff"
        resp.headers["Content-Security-Policy"] = (
            "default-src 'self'; style-src 'self' 'unsafe-inline'; img-src 'self' data:; "
            "frame-ancestors 'none'; form-action 'self'")
        resp.headers["Referrer-Policy"] = "no-referrer"
        if app.config["SESSION_COOKIE_SECURE"]:
            resp.headers["Strict-Transport-Security"] = "max-age=31536000; includeSubDomains"
        return resp

    portal.register(app, SimpleNamespace(
        db=db, log=log, vault=vault, current_user=current_user, require_auth=require_auth,
        register_fail=register_fail, locked=locked))
    return app


if __name__ == "__main__":
    create_app().run(debug=False, port=5000)
