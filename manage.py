"""Admin CLI (self-registration is closed in production; the first sim_admin is created here).

    python manage.py create-client "<name>"
    python manage.py create-user <username> [--role ROLE] [--client "<name>"]
    python manage.py seed-demo                      (development only)

Roles: client_admin, client_reader, consultant, forensic, sim_admin. The password is prompted
(or piped on stdin), min 12 chars; the user must change it at first login and enroll the 2FA app.
"""
import getpass
import os
import secrets
import sqlite3
import sys

from app import ROLES, CLIENT, create_app


def client_id(app, name):
    con = sqlite3.connect(app.config["DB_PATH"])
    try:
        row = con.execute("SELECT id FROM clients WHERE name=?", (name,)).fetchone()
        return row[0] if row else None
    finally:
        con.close()


def add_client(app, name):
    import time
    con = sqlite3.connect(app.config["DB_PATH"])
    try:
        with con:
            con.execute("INSERT INTO clients(name,created) VALUES(?,?)", (name, time.time()))
        return True
    except sqlite3.IntegrityError:
        return False
    finally:
        con.close()


def main(argv):
    args = argv[1:]
    if not args:
        print(__doc__)
        return 2
    app = create_app()                      # also creates/migrates the schema
    cmd = args[0]
    if cmd == "create-client" and len(args) == 2:
        print("Client created." if add_client(app, args[1]) else "Client already exists.")
        return 0
    if cmd == "create-user" and len(args) >= 2:
        username, opts = args[1], dict(zip(args[2::2], args[3::2]))
        role, cname = opts.get("--role", "client_reader"), opts.get("--client")
        if role not in ROLES or (role in CLIENT) != (cname is not None):
            print("Invalid role, or --client is required exactly for client_admin/client_reader.")
            return 1
        cid = client_id(app, cname) if cname else None
        if cname and cid is None:
            print("Unknown client; create it first with create-client.")
            return 1
        password = getpass.getpass("Password: ") if sys.stdin.isatty() else sys.stdin.readline().rstrip("\r\n")
        if len(password) < 12 or not (3 <= len(username) <= 32 and username.replace("_", "").isalnum()):
            print("Invalid username (3-32 alnum/_) or password shorter than 12.")
            return 1
        try:
            app.create_user(username, password, role, cid, must_change=True)
        except sqlite3.IntegrityError:
            print("User already exists.")
            return 1
        print(f"User {username} ({role}) created. Password change + authenticator enrollment at first login.")
        return 0
    if cmd == "seed-demo":
        if os.environ.get("SIM_ENV") == "production":
            print("seed-demo is for development only.")
            return 1
        add_client(app, "Cliente Demo")
        cid = client_id(app, "Cliente Demo")
        for name, role in (("admin_sim", "sim_admin"), ("consultor", "consultant"), ("forense", "forensic"),
                           ("cliente_admin", "client_admin"), ("cliente_lector", "client_reader")):
            pw = secrets.token_urlsafe(12)
            try:
                app.create_user(name, pw, role, cid if role in CLIENT else None)
                print(f"{name:15} {role:15} password: {pw}")
            except sqlite3.IntegrityError:
                print(f"{name} already exists")
        return 0
    print(__doc__)
    return 2


if __name__ == "__main__":
    sys.exit(main(sys.argv))
