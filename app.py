"""Login with two factors: password (step 1) + TOTP code (step 2).

Session stages (kept in the signed cookie, always rebuilt with session.clear()):
  enroll        -> registered, must confirm the authenticator app once
  pending_2fa   -> password OK, second factor still missing (NO access to /panel)
  authenticated -> both factors verified
"""
import hmac
import os
import sqlite3
import time
from functools import wraps

import segno
from flask import (Flask, abort, flash, g, redirect, render_template, request,
                   session, url_for)
from werkzeug.security import check_password_hash, generate_password_hash

import totp

PENDING_TTL = 300        # seconds the user has to finish step 2
MAX_FAILS = 5            # wrong codes/passwords before lock
LOCK_SECONDS = 300
DUMMY_HASH = generate_password_hash("dummy-for-timing")


def token():
    return os.urandom(16).hex()


def create_app(db_path="2fa.db", clock=time.time):
    app = Flask(__name__)
    key_file = os.path.join(os.path.dirname(os.path.abspath(__file__)), "session.key")
    if not os.path.exists(key_file):
        with open(key_file, "w") as f:
            f.write(os.urandom(32).hex())
    with open(key_file) as f:
        app.secret_key = f.read()
    app.config.update(SESSION_COOKIE_HTTPONLY=True, SESSION_COOKIE_SAMESITE="Lax",
                      DB_PATH=db_path)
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
        """)
    c.close()

    def log(event, username=None, detail=""):
        """Forensic trail: every security-relevant event is recorded."""
        db().execute("INSERT INTO audit(ts,username,event,ip,detail) VALUES(?,?,?,?,?)",
                     (app.clock(), username, event, request.remote_addr, detail))
        db().commit()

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
                return f(*a, **kw)
            return wrapper
        return deco

    @app.before_request
    def csrf_protect():
        if request.method == "POST":
            expected = session.get("csrf", "")
            if not expected or not hmac.compare_digest(expected, request.form.get("csrf", "")):
                abort(400, "CSRF token invalido")

    @app.context_processor
    def inject_csrf():
        if "csrf" not in session:
            session["csrf"] = token()
        return {"csrf": session["csrf"]}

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

    # ---------- routes ----------
    @app.get("/")
    def index():
        return redirect(url_for("panel" if session.get("stage") == "authenticated" else "login"))

    @app.route("/register", methods=["GET", "POST"])
    def register():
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
                        (username, generate_password_hash(password), totp.new_seed()))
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
            step = totp.verify(u["totp_seed"], request.form.get("code", "").strip(),
                               app.clock(), u["last_step"])
            if step:
                db().execute("UPDATE users SET totp_confirmed=1,last_step=? WHERE id=?",
                             (step, u["id"]))
                db().commit()
                log("2fa_enrolled", u["username"])
                start_stage("authenticated", u["id"])
                return redirect(url_for("panel"))
            register_fail(u, "enroll_code_fail")
            flash("Codigo incorrecto.", "error")
        uri = totp.provisioning_uri(u["totp_seed"], u["username"])
        qr = segno.make(uri).svg_inline(scale=5, dark="#0b1220", light="#ffffff")
        return render_template("enroll.html", qr=qr, seed=u["totp_seed"])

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
            step = totp.verify(u["totp_seed"], request.form.get("code", "").strip(),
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

    @app.get("/panel")
    @require_stage("authenticated")
    def panel():
        u = current_user()
        events = db().execute("SELECT * FROM audit WHERE username=? OR username IS NULL "
                              "ORDER BY id DESC LIMIT 25", (u["username"],)).fetchall()
        return render_template("panel.html", username=u["username"], events=events)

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
        resp.headers["Content-Security-Policy"] = "default-src 'self'; style-src 'self' 'unsafe-inline'; img-src 'self' data:"
        return resp

    return app


if __name__ == "__main__":
    create_app().run(debug=False, port=5000)
