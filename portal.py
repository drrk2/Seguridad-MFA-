"""Portal SIM Aliado Seguro: business modules on top of the 2FA login.

Modules: deliverables vault, service desk + alerts API, chain of custody, test authorizations,
training and administration. Access rule everywhere: client users only see rows of their own
client; SIM staff (consultant, forensic, sim_admin) see every client.
"""
import hashlib
import hmac
import io
import json
import os
import re
import secrets
import sqlite3
from datetime import datetime, timezone

from flask import abort, flash, jsonify, redirect, render_template, request, send_file, session, url_for
from werkzeug.security import check_password_hash
from werkzeug.utils import secure_filename

MAX_UPLOAD = 20 * 1024 * 1024
ROLES = ("client_admin", "client_reader", "consultant", "forensic", "sim_admin")
STAFF = ("consultant", "forensic", "sim_admin")
CLIENT = ("client_admin", "client_reader")
SEVERITIES = ("low", "medium", "high", "critical")
SEV_ES = {"low": "baja", "medium": "media", "high": "alta", "critical": "crítica"}
TICKET_STATES = ("open", "in_progress", "closed")
STORED_NAME = re.compile(r"^[0-9a-f]{32}\.bin$")

COURSES = [
    ("Linux I", "Fundamentos de Linux para administración segura.", 20),
    ("Linux II", "Administración avanzada, servicios y endurecimiento.", 20),
    ("Diseño de redes seguras", "Segmentación, VPN y monitoreo.", 16),
    ("Seguridad lógica", "Control de acceso, cifrado y buenas prácticas.", 12),
    ("Taller de virus en vivo", "Análisis de malware en laboratorio aislado.", 8),
]

SCHEMA = """
CREATE TABLE IF NOT EXISTS clients(id INTEGER PRIMARY KEY, name TEXT UNIQUE NOT NULL, created REAL);
CREATE TABLE IF NOT EXISTS deliverables(
  id INTEGER PRIMARY KEY, client_id INTEGER NOT NULL REFERENCES clients(id), title TEXT NOT NULL,
  version INTEGER NOT NULL, filename TEXT NOT NULL, size INTEGER NOT NULL, sha256 TEXT NOT NULL,
  stored TEXT NOT NULL, uploaded_by INTEGER NOT NULL REFERENCES users(id), ts REAL NOT NULL,
  UNIQUE(client_id, title, version));
CREATE TABLE IF NOT EXISTS receipts(
  id INTEGER PRIMARY KEY, deliverable_id INTEGER NOT NULL REFERENCES deliverables(id),
  user_id INTEGER NOT NULL REFERENCES users(id), kind TEXT NOT NULL, ts REAL NOT NULL, ip TEXT);
CREATE TABLE IF NOT EXISTS tickets(
  id INTEGER PRIMARY KEY, client_id INTEGER NOT NULL REFERENCES clients(id), kind TEXT NOT NULL,
  severity TEXT NOT NULL, title TEXT NOT NULL, body TEXT NOT NULL, status TEXT NOT NULL DEFAULT 'open',
  created_by INTEGER REFERENCES users(id), ts REAL NOT NULL, updated REAL NOT NULL);
CREATE TABLE IF NOT EXISTS ticket_comments(
  id INTEGER PRIMARY KEY, ticket_id INTEGER NOT NULL REFERENCES tickets(id),
  user_id INTEGER NOT NULL REFERENCES users(id), body TEXT NOT NULL, ts REAL NOT NULL);
CREATE TABLE IF NOT EXISTS evidence(
  id INTEGER PRIMARY KEY, client_id INTEGER NOT NULL REFERENCES clients(id), case_ref TEXT NOT NULL,
  description TEXT NOT NULL, filename TEXT NOT NULL, size INTEGER NOT NULL, sha256 TEXT NOT NULL,
  stored TEXT NOT NULL, custodian_id INTEGER NOT NULL REFERENCES users(id), ts REAL NOT NULL);
CREATE TABLE IF NOT EXISTS custody_log(
  id INTEGER PRIMARY KEY, evidence_id INTEGER NOT NULL REFERENCES evidence(id), ts REAL NOT NULL,
  actor_id INTEGER NOT NULL, action TEXT NOT NULL, to_user INTEGER, note TEXT NOT NULL,
  prev_hash TEXT NOT NULL, entry_hash TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS authorizations(
  id INTEGER PRIMARY KEY, client_id INTEGER NOT NULL REFERENCES clients(id), title TEXT NOT NULL,
  scope TEXT NOT NULL, assets TEXT NOT NULL, window_start REAL NOT NULL, window_end REAL NOT NULL,
  emergency_contact TEXT NOT NULL, terms_hash TEXT NOT NULL, status TEXT NOT NULL DEFAULT 'pending',
  created_by INTEGER NOT NULL REFERENCES users(id), ts REAL NOT NULL,
  decided_by INTEGER REFERENCES users(id), decided_ts REAL);
CREATE TABLE IF NOT EXISTS courses(
  id INTEGER PRIMARY KEY, title TEXT UNIQUE NOT NULL, description TEXT NOT NULL, hours INTEGER NOT NULL);
CREATE TABLE IF NOT EXISTS enrollments(
  id INTEGER PRIMARY KEY, course_id INTEGER NOT NULL REFERENCES courses(id),
  user_id INTEGER NOT NULL REFERENCES users(id), status TEXT NOT NULL DEFAULT 'enrolled', ts REAL NOT NULL,
  UNIQUE(course_id, user_id));
"""


def init_schema(db_path):
    con = sqlite3.connect(db_path)
    with con:
        con.executescript(SCHEMA)
        cols = {r[1] for r in con.execute("PRAGMA table_info(users)")}
        for name, ddl in (("role", "TEXT NOT NULL DEFAULT 'client_reader'"),
                          ("client_id", "INTEGER REFERENCES clients(id)"),
                          ("must_change", "INTEGER NOT NULL DEFAULT 0")):
            if name not in cols:
                con.execute(f"ALTER TABLE users ADD COLUMN {name} {ddl}")
        if con.execute("SELECT COUNT(*) FROM courses").fetchone()[0] == 0:
            con.executemany("INSERT INTO courses(title,description,hours) VALUES(?,?,?)", COURSES)
    con.close()


def fmt_dt(ts):
    return datetime.fromtimestamp(ts, timezone.utc).strftime("%Y-%m-%d %H:%M UTC") if ts else "-"


def parse_dt(text):
    try:
        return datetime.fromisoformat(text).replace(tzinfo=timezone.utc).timestamp()
    except (ValueError, TypeError):
        return None


def sha256(data):
    return hashlib.sha256(data).hexdigest()


def dashboard(db, u):
    cid = u["client_id"] if u["role"] in CLIENT else None
    if u["role"] in CLIENT and cid is None:
        cid = -1

    def count(table, extra=""):
        if cid is None:
            return db.execute(f"SELECT COUNT(*) FROM {table} WHERE 1=1 {extra}").fetchone()[0]
        return db.execute(f"SELECT COUNT(*) FROM {table} WHERE client_id=? {extra}", (cid,)).fetchone()[0]

    return {"deliverables": count("deliverables"),
            "tickets_open": count("tickets", "AND status!='closed'"),
            "evidence": count("evidence"),
            "auth_pending": count("authorizations", "AND status='pending'")}


def pending_items(db, u, limit=8):
    """What needs this user's attention, most urgent first: [{label, detail, url, tag}]."""
    sev = "CASE severity WHEN 'critical' THEN 0 WHEN 'high' THEN 1 WHEN 'medium' THEN 2 ELSE 3 END"
    items = []

    def add(rows, tag, label, detail, route, key="id"):
        for r in rows:
            items.append({"label": label(r), "detail": detail(r), "url": url_for(route, **{route_arg[route]: r[key]}),
                          "tag": tag})

    route_arg = {"deliverable_view": "did", "ticket_view": "tid", "authorization_view": "aid",
                 "custody_view": "eid"}
    if u["role"] in CLIENT:
        cid = u["client_id"] if u["client_id"] is not None else -1
        if u["role"] == "client_admin":
            add(db.execute("SELECT * FROM authorizations WHERE client_id=? AND status='pending' ORDER BY ts DESC",
                           (cid,)).fetchall(), "autorizacion", lambda r: f"Autorización: {r['title']}",
                lambda r: "Necesita tu decisión", "authorization_view")
        add(db.execute("SELECT * FROM deliverables d WHERE client_id=? AND NOT EXISTS ("
                       "SELECT 1 FROM receipts r WHERE r.deliverable_id=d.id AND r.user_id=? AND r.kind='ack') "
                       "ORDER BY ts DESC", (cid, u["id"])).fetchall(), "entregable",
            lambda r: f"Informe: {r['title']} (versión {r['version']})",
            lambda r: f"Publicado el {fmt_dt(r['ts'])}. Falta confirmar que lo recibiste.", "deliverable_view")
        add(db.execute("SELECT * FROM tickets WHERE client_id=? AND status='open' ORDER BY ts DESC",
                       (cid,)).fetchall(), "ticket", lambda r: f"Ticket: {r['title']}",
            lambda r: f"Abierto el {fmt_dt(r['ts'])}", "ticket_view")
    else:
        add(db.execute(f"SELECT * FROM tickets WHERE kind='alert' AND status IN ('open','in_progress') "
                       f"ORDER BY {sev}, ts LIMIT ?", (limit,)).fetchall(), "alerta",
            lambda r: f"Alerta: {r['title']}", lambda r: f"Severidad {SEV_ES.get(r['severity'], r['severity'])}. Recibida el {fmt_dt(r['ts'])}",
            "ticket_view")
        who, args = ("", ()) if u["role"] == "sim_admin" else ("AND created_by=? ", (u["id"],))
        add(db.execute(f"SELECT * FROM authorizations WHERE status='pending' {who}ORDER BY ts DESC LIMIT ?",
                       (*args, limit)).fetchall(), "autorizacion", lambda r: f"Autorización: {r['title']}",
            lambda r: "Espera la decisión del cliente", "authorization_view")
        add(db.execute(f"SELECT * FROM tickets WHERE kind!='alert' AND status IN ('open','in_progress') "
                       f"ORDER BY {sev}, ts DESC LIMIT ?", (limit,)).fetchall(), "ticket",
            lambda r: f"Ticket: {r['title']}", lambda r: f"Severidad {SEV_ES.get(r['severity'], r['severity'])}. Abierto el {fmt_dt(r['ts'])}",
            "ticket_view")
        add(db.execute("SELECT * FROM evidence WHERE custodian_id=? ORDER BY ts DESC LIMIT ?",
                       (u["id"], limit)).fetchall(), "evidencia", lambda r: f"Evidencia bajo tu custodia: {r['case_ref']}",
            lambda r: r["description"][:80], "custody_view")
    return items[:limit]


def register(app, h):
    db, log, vault, current_user, require_auth = h.db, h.log, h.vault, h.current_user, h.require_auth
    files_dir = os.environ.get("SIM_FILES") or app.config["DB_PATH"] + ".files"
    os.makedirs(files_dir, exist_ok=True)
    app.config["FILES_DIR"] = files_dir

    # ---------- helpers ----------
    def is_staff(u):
        return u["role"] in STAFF

    def visible_client(u):
        """client_id a client user is limited to; None for staff (all clients)."""
        if is_staff(u):
            return None
        return u["client_id"] if u["client_id"] is not None else -1

    def may_see(u, client_id):
        return is_staff(u) or u["client_id"] == client_id

    def get_or_404(table, row_id, u):
        row = db().execute(f"SELECT * FROM {table} WHERE id=?", (row_id,)).fetchone()
        if row is None or not may_see(u, row["client_id"]):
            abort(404)                       # same answer for "missing" and "not yours"
        return row

    def clients():
        return db().execute("SELECT * FROM clients ORDER BY name").fetchall()

    def pick_client(u):
        """Client chosen in a form: staff pick any; client users are pinned to their own."""
        if not is_staff(u):
            return u["client_id"]
        row = db().execute("SELECT id FROM clients WHERE id=?", (request.form.get("client_id", type=int),)).fetchone()
        return row["id"] if row else None

    def read_upload(field="file"):
        f = request.files.get(field)
        if not f or not f.filename:
            return None
        data = f.read()
        if not data:
            return None
        return secure_filename(f.filename) or "archivo", data

    def store(data):
        name = secrets.token_hex(16) + ".bin"
        with open(os.path.join(files_dir, name), "wb") as fh:
            fh.write(vault.encrypt(data))
        return name

    def load(name):
        if not STORED_NAME.match(name):
            abort(404)
        try:
            with open(os.path.join(files_dir, name), "rb") as fh:
                return vault.decrypt(fh.read())
        except OSError:
            abort(404)

    def send(data, filename):
        resp = send_file(io.BytesIO(data), as_attachment=True, download_name=filename,
                         mimetype="application/octet-stream")
        resp.headers["X-Content-Type-Options"] = "nosniff"
        return resp

    def clean(field, maxlen):
        return request.form.get(field, "").strip()[:maxlen]

    def users_of(*roles):
        marks = ",".join("?" * len(roles))
        return db().execute(f"SELECT id,username,role FROM users WHERE role IN ({marks}) ORDER BY username",
                            roles).fetchall()

    # =================== deliverables vault ===================
    @app.get("/deliverables")
    @require_auth()
    def deliverables():
        u = current_user()
        cid = visible_client(u)
        sql = ("SELECT d.*, c.name AS client, x.username AS uploader FROM deliverables d "
               "JOIN clients c ON c.id=d.client_id JOIN users x ON x.id=d.uploaded_by ")
        if cid is None:
            rows = db().execute(sql + "ORDER BY d.ts DESC LIMIT 300").fetchall()
        else:
            rows = db().execute(sql + "WHERE d.client_id=? ORDER BY d.ts DESC LIMIT 300", (cid,)).fetchall()
        return render_template("deliverables.html", rows=rows)

    @app.route("/deliverables/new", methods=["GET", "POST"])
    @require_auth(*STAFF)
    def deliverable_new():
        u = current_user()
        if request.method == "POST":
            cid, title, up = pick_client(u), clean("title", 160), read_upload()
            if cid is None or not title or up is None:
                flash("Elige un cliente, escribe un título y adjunta un archivo que no esté vacío.", "error")
            else:
                filename, data = up
                ver = db().execute("SELECT COALESCE(MAX(version),0)+1 FROM deliverables "
                                   "WHERE client_id=? AND title=?", (cid, title)).fetchone()[0]
                cur = db().execute(
                    "INSERT INTO deliverables(client_id,title,version,filename,size,sha256,stored,uploaded_by,ts)"
                    " VALUES(?,?,?,?,?,?,?,?,?)",
                    (cid, title, ver, filename, len(data), sha256(data), store(data), u["id"], app.clock()))
                db().commit()
                log("deliverable_published", u["username"], f"id={cur.lastrowid} v{ver}")
                return redirect(url_for("deliverable_view", did=cur.lastrowid))
        return render_template("deliverable_new.html", clients=clients())

    @app.get("/deliverables/<int:did>")
    @require_auth()
    def deliverable_view(did):
        u = current_user()
        d = get_or_404("deliverables", did, u)
        versions = db().execute("SELECT id,version,ts,sha256 FROM deliverables WHERE client_id=? AND title=? "
                                "ORDER BY version DESC", (d["client_id"], d["title"])).fetchall()
        sql = ("SELECT r.*, x.username FROM receipts r JOIN users x ON x.id=r.user_id "
               "WHERE r.deliverable_id=? ")
        if is_staff(u):
            rec = db().execute(sql + "ORDER BY r.id DESC", (did,)).fetchall()
        else:
            rec = db().execute(sql + "AND r.user_id=? ORDER BY r.id DESC", (did, u["id"])).fetchall()
        acked = any(r["kind"] == "ack" and r["user_id"] == u["id"] for r in rec)
        client = db().execute("SELECT name FROM clients WHERE id=?", (d["client_id"],)).fetchone()["name"]
        return render_template("deliverable.html", d=d, versions=versions, receipts=rec, acked=acked, client=client)

    @app.get("/deliverables/<int:did>/download")
    @require_auth()
    def deliverable_download(did):
        u = current_user()
        d = get_or_404("deliverables", did, u)
        data = load(d["stored"])
        if sha256(data) != d["sha256"]:
            log("integrity_failure", u["username"], f"deliverable {did}")
            abort(500)
        db().execute("INSERT INTO receipts(deliverable_id,user_id,kind,ts,ip) VALUES(?,?,?,?,?)",
                     (did, u["id"], "download", app.clock(), request.remote_addr))
        db().commit()
        log("deliverable_download", u["username"], f"id={did}")
        return send(data, d["filename"])

    @app.post("/deliverables/<int:did>/ack")
    @require_auth(*CLIENT)
    def deliverable_ack(did):
        u = current_user()
        get_or_404("deliverables", did, u)
        if not db().execute("SELECT 1 FROM receipts WHERE deliverable_id=? AND user_id=? AND kind='ack'",
                            (did, u["id"])).fetchone():
            db().execute("INSERT INTO receipts(deliverable_id,user_id,kind,ts,ip) VALUES(?,?,?,?,?)",
                         (did, u["id"], "ack", app.clock(), request.remote_addr))
            db().commit()
            log("deliverable_ack", u["username"], f"id={did}")
        return redirect(url_for("deliverable_view", did=did))

    # =================== service desk + alerts ===================
    @app.get("/tickets")
    @require_auth()
    def tickets():
        u = current_user()
        cid = visible_client(u)
        sql = "SELECT t.*, c.name AS client FROM tickets t JOIN clients c ON c.id=t.client_id "
        order = "ORDER BY (t.status='closed'), t.ts DESC LIMIT 300"
        rows = (db().execute(sql + order).fetchall() if cid is None
                else db().execute(sql + "WHERE t.client_id=? " + order, (cid,)).fetchall())
        return render_template("tickets.html", rows=rows)

    @app.route("/tickets/new", methods=["GET", "POST"])
    @require_auth()
    def ticket_new():
        u = current_user()
        if request.method == "POST":
            cid, title, body = pick_client(u), clean("title", 160), clean("body", 4000)
            sev = request.form.get("severity", "")
            if cid is None or not title or not body or sev not in SEVERITIES:
                flash("Elige un cliente y una severidad, y escribe un título y una descripción.", "error")
            else:
                now = app.clock()
                cur = db().execute("INSERT INTO tickets(client_id,kind,severity,title,body,created_by,ts,updated)"
                                   " VALUES(?,?,?,?,?,?,?,?)", (cid, "request", sev, title, body, u["id"], now, now))
                db().commit()
                log("ticket_created", u["username"], f"id={cur.lastrowid}")
                return redirect(url_for("ticket_view", tid=cur.lastrowid))
        return render_template("ticket_new.html", clients=clients(), severities=SEVERITIES)

    @app.route("/tickets/<int:tid>", methods=["GET", "POST"])
    @require_auth()
    def ticket_view(tid):
        u = current_user()
        t = get_or_404("tickets", tid, u)
        if request.method == "POST":
            body, status = clean("body", 4000), request.form.get("status")
            if status and is_staff(u) and status in TICKET_STATES and status != t["status"]:
                db().execute("UPDATE tickets SET status=?,updated=? WHERE id=?", (status, app.clock(), tid))
                log("ticket_status", u["username"], f"id={tid} {t['status']}->{status}")
            if body:
                db().execute("INSERT INTO ticket_comments(ticket_id,user_id,body,ts) VALUES(?,?,?,?)",
                             (tid, u["id"], body, app.clock()))
                db().execute("UPDATE tickets SET updated=? WHERE id=?", (app.clock(), tid))
                log("ticket_comment", u["username"], f"id={tid}")
            db().commit()
            return redirect(url_for("ticket_view", tid=tid))
        comments = db().execute("SELECT c.*, x.username FROM ticket_comments c JOIN users x ON x.id=c.user_id "
                                "WHERE ticket_id=? ORDER BY c.id", (tid,)).fetchall()
        client = db().execute("SELECT name FROM clients WHERE id=?", (t["client_id"],)).fetchone()["name"]
        return render_template("ticket.html", t=t, comments=comments, client=client, states=TICKET_STATES)

    @app.post("/api/v1/alerts")
    def api_alerts():
        """Monitoring platform -> portal. Bearer token (SIM_ALERT_TOKEN); JSON body."""
        expected = os.environ.get("SIM_ALERT_TOKEN", "")
        if not expected:
            return jsonify(error="alerts API disabled"), 503
        given = request.headers.get("Authorization", "")
        if not given.startswith("Bearer ") or not hmac.compare_digest(given[7:], expected):
            log("alert_auth_fail", detail="bad token")
            return jsonify(error="unauthorized"), 401
        data = request.get_json(silent=True)
        if not isinstance(data, dict) or request.content_length is None or request.content_length > 16 * 1024:
            return jsonify(error="invalid JSON body"), 400
        client = db().execute("SELECT id FROM clients WHERE name=?", (str(data.get("client", "")),)).fetchone()
        sev, title, detail = data.get("severity"), str(data.get("title", "")).strip()[:160], str(data.get("detail", ""))[:4000]
        if client is None or sev not in SEVERITIES or not title:
            return jsonify(error="client (existing name), severity and title are required"), 422
        now = app.clock()
        cur = db().execute("INSERT INTO tickets(client_id,kind,severity,title,body,created_by,ts,updated) "
                           "VALUES(?,?,?,?,?,NULL,?,?)",
                           (client["id"], "alert", sev, title, detail or "(sin detalle)", now, now))
        db().commit()
        log("alert_received", detail=f"ticket={cur.lastrowid} sev={sev}")
        return jsonify(id=cur.lastrowid), 201

    # =================== chain of custody ===================
    def chain_add(evidence_id, actor_id, action, to_user=None, note=""):
        last = db().execute("SELECT entry_hash FROM custody_log WHERE evidence_id=? ORDER BY id DESC LIMIT 1",
                            (evidence_id,)).fetchone()
        prev, ts = (last["entry_hash"] if last else "0" * 64), app.clock()
        eh = sha256(json.dumps([evidence_id, ts, actor_id, action, to_user, note, prev]).encode())
        db().execute("INSERT INTO custody_log(evidence_id,ts,actor_id,action,to_user,note,prev_hash,entry_hash)"
                     " VALUES(?,?,?,?,?,?,?,?)", (evidence_id, ts, actor_id, action, to_user, note, prev, eh))
        db().commit()

    def chain_ok(evidence_id):
        prev = "0" * 64
        for r in db().execute("SELECT * FROM custody_log WHERE evidence_id=? ORDER BY id", (evidence_id,)):
            eh = sha256(json.dumps([r["evidence_id"], r["ts"], r["actor_id"], r["action"], r["to_user"],
                                    r["note"], prev]).encode())
            if r["prev_hash"] != prev or r["entry_hash"] != eh:
                return False
            prev = eh
        return True

    @app.get("/custody")
    @require_auth()
    def custody():
        u = current_user()
        cid = visible_client(u)
        sql = ("SELECT e.*, c.name AS client, x.username AS custodian FROM evidence e "
               "JOIN clients c ON c.id=e.client_id JOIN users x ON x.id=e.custodian_id ")
        rows = (db().execute(sql + "ORDER BY e.ts DESC LIMIT 300").fetchall() if cid is None
                else db().execute(sql + "WHERE e.client_id=? ORDER BY e.ts DESC LIMIT 300", (cid,)).fetchall())
        return render_template("custody.html", rows=rows)

    @app.route("/custody/new", methods=["GET", "POST"])
    @require_auth("forensic", "sim_admin")
    def custody_new():
        u = current_user()
        if request.method == "POST":
            cid, case, desc, up = pick_client(u), clean("case_ref", 80), clean("description", 2000), read_upload()
            if cid is None or not case or not desc or up is None:
                flash("Elige un cliente, escribe el caso y la descripción, y adjunta un archivo de evidencia que no esté vacío.", "error")
            else:
                filename, data = up
                cur = db().execute(
                    "INSERT INTO evidence(client_id,case_ref,description,filename,size,sha256,stored,custodian_id,ts)"
                    " VALUES(?,?,?,?,?,?,?,?,?)",
                    (cid, case, desc, filename, len(data), sha256(data), store(data), u["id"], app.clock()))
                db().commit()
                chain_add(cur.lastrowid, u["id"], "registered", note=f"sha256={sha256(data)}")
                log("evidence_registered", u["username"], f"id={cur.lastrowid}")
                return redirect(url_for("custody_view", eid=cur.lastrowid))
        return render_template("custody_new.html", clients=clients())

    @app.get("/custody/<int:eid>")
    @require_auth()
    def custody_view(eid):
        u = current_user()
        e = get_or_404("evidence", eid, u)
        entries = db().execute(
            "SELECT l.*, a.username AS actor, t.username AS target FROM custody_log l "
            "JOIN users a ON a.id=l.actor_id LEFT JOIN users t ON t.id=l.to_user "
            "WHERE evidence_id=? ORDER BY l.id", (eid,)).fetchall()
        client = db().execute("SELECT name FROM clients WHERE id=?", (e["client_id"],)).fetchone()["name"]
        custodian = db().execute("SELECT username FROM users WHERE id=?", (e["custodian_id"],)).fetchone()["username"]
        can_act = u["role"] in ("forensic", "sim_admin") and (u["id"] == e["custodian_id"] or u["role"] == "sim_admin")
        return render_template("custody_detail.html", e=e, entries=entries, ok=chain_ok(eid), client=client,
                               custodian=custodian, can_act=can_act,
                               staff=users_of("forensic", "consultant", "sim_admin"))

    @app.post("/custody/<int:eid>/transfer")
    @require_auth("forensic", "sim_admin")
    def custody_transfer(eid):
        u = current_user()
        e = get_or_404("evidence", eid, u)
        if u["id"] != e["custodian_id"] and u["role"] != "sim_admin":
            log("forbidden", u["username"], f"transfer evidence {eid}")
            abort(403)
        target = db().execute("SELECT id FROM users WHERE id=? AND role IN ('forensic','consultant','sim_admin')",
                              (request.form.get("to", type=int),)).fetchone()
        if target is None or target["id"] == e["custodian_id"]:
            flash("Ese destinatario no es válido.", "error")
        else:
            db().execute("UPDATE evidence SET custodian_id=? WHERE id=?", (target["id"], eid))
            chain_add(eid, u["id"], "transfer", target["id"], clean("note", 500))
            log("evidence_transfer", u["username"], f"id={eid} to={target['id']}")
        return redirect(url_for("custody_view", eid=eid))

    @app.post("/custody/<int:eid>/verify")
    @require_auth("forensic", "sim_admin")
    def custody_verify(eid):
        u = current_user()
        e = get_or_404("evidence", eid, u)
        up = read_upload()
        if up is None:
            flash("Sube el archivo que quieres comparar.", "error")
        else:
            same = hmac.compare_digest(sha256(up[1]), e["sha256"])
            chain_add(eid, u["id"], "verify_ok" if same else "verify_MISMATCH", note=f"sha256={sha256(up[1])}")
            log("evidence_verify", u["username"], f"id={eid} match={same}")
            flash("El hash coincide: la evidencia no ha cambiado." if same else
                  "El hash no coincide con el registrado. La evidencia pudo haber cambiado.", "ok" if same else "error")
        return redirect(url_for("custody_view", eid=eid))

    @app.get("/custody/<int:eid>/download")
    @require_auth("forensic", "sim_admin")
    def custody_download(eid):
        u = current_user()
        e = get_or_404("evidence", eid, u)
        data = load(e["stored"])
        if sha256(data) != e["sha256"]:
            log("integrity_failure", u["username"], f"evidence {eid}")
            abort(500)
        chain_add(eid, u["id"], "download")
        log("evidence_download", u["username"], f"id={eid}")
        return send(data, e["filename"])

    # =================== test authorizations ===================
    @app.get("/authorizations")
    @require_auth()
    def authorizations():
        u = current_user()
        cid = visible_client(u)
        sql = "SELECT a.*, c.name AS client FROM authorizations a JOIN clients c ON c.id=a.client_id "
        rows = (db().execute(sql + "ORDER BY a.ts DESC LIMIT 300").fetchall() if cid is None
                else db().execute(sql + "WHERE a.client_id=? ORDER BY a.ts DESC LIMIT 300", (cid,)).fetchall())
        return render_template("authorizations.html", rows=rows)

    @app.route("/authorizations/new", methods=["GET", "POST"])
    @require_auth("consultant", "sim_admin")
    def authorization_new():
        u = current_user()
        if request.method == "POST":
            cid = pick_client(u)
            f = {k: clean(k, n) for k, n in (("title", 160), ("scope", 2000), ("assets", 2000),
                                             ("emergency_contact", 300))}
            start, end = parse_dt(request.form.get("window_start")), parse_dt(request.form.get("window_end"))
            if cid is None or not all(f.values()) or start is None or end is None or end <= start:
                flash("Llena todos los campos. La ventana debe terminar después de empezar.", "error")
            else:
                terms = sha256(json.dumps([cid, f, start, end], sort_keys=True).encode())
                cur = db().execute(
                    "INSERT INTO authorizations(client_id,title,scope,assets,window_start,window_end,"
                    "emergency_contact,terms_hash,created_by,ts) VALUES(?,?,?,?,?,?,?,?,?,?)",
                    (cid, f["title"], f["scope"], f["assets"], start, end, f["emergency_contact"], terms,
                     u["id"], app.clock()))
                db().commit()
                log("authorization_created", u["username"], f"id={cur.lastrowid}")
                return redirect(url_for("authorization_view", aid=cur.lastrowid))
        return render_template("authorization_new.html", clients=clients())

    @app.get("/authorizations/<int:aid>")
    @require_auth()
    def authorization_view(aid):
        u = current_user()
        a = get_or_404("authorizations", aid, u)
        names = {r["id"]: r["username"] for r in db().execute("SELECT id,username FROM users")}
        client = db().execute("SELECT name FROM clients WHERE id=?", (a["client_id"],)).fetchone()["name"]
        return render_template("authorization.html", a=a, client=client, names=names, now=app.clock(),
                               can_decide=(u["role"] == "client_admin" and a["status"] == "pending"),
                               can_revoke=(u["role"] in ("consultant", "sim_admin")
                                           and a["status"] in ("pending", "accepted")))

    @app.post("/authorizations/<int:aid>/decide")
    @require_auth("client_admin")
    def authorization_decide(aid):
        u = current_user()
        a = get_or_404("authorizations", aid, u)
        decision = request.form.get("decision")
        if a["status"] != "pending" or decision not in ("accepted", "rejected"):
            abort(400)
        if h.locked(u) or not check_password_hash(u["pw_hash"], request.form.get("password", "")):
            h.register_fail(u, "reauth_fail")
            flash("Contraseña incorrecta. Tu decisión no quedó registrada.", "error")
        elif decision == "accepted" and a["window_end"] <= app.clock():
            flash("La ventana de trabajo ya terminó. Pide una autorización nueva.", "error")
        else:
            db().execute("UPDATE authorizations SET status=?,decided_by=?,decided_ts=? WHERE id=?",
                         (decision, u["id"], app.clock(), aid))
            db().commit()
            log("authorization_" + decision, u["username"], f"id={aid} terms={a['terms_hash'][:12]}")
        return redirect(url_for("authorization_view", aid=aid))

    @app.post("/authorizations/<int:aid>/revoke")
    @require_auth("consultant", "sim_admin")
    def authorization_revoke(aid):
        u = current_user()
        a = get_or_404("authorizations", aid, u)
        if a["status"] in ("pending", "accepted"):
            db().execute("UPDATE authorizations SET status='revoked',decided_by=?,decided_ts=? WHERE id=?",
                         (u["id"], app.clock(), aid))
            db().commit()
            log("authorization_revoked", u["username"], f"id={aid}")
        return redirect(url_for("authorization_view", aid=aid))

    # =================== training ===================
    @app.get("/training")
    @require_auth()
    def training():
        u = current_user()
        courses = db().execute("SELECT * FROM courses ORDER BY title").fetchall()
        mine = {r["course_id"]: r["status"] for r in
                db().execute("SELECT course_id,status FROM enrollments WHERE user_id=?", (u["id"],))}
        pending = []
        if u["role"] == "sim_admin":
            pending = db().execute("SELECT e.id, x.username, c.title FROM enrollments e "
                                   "JOIN users x ON x.id=e.user_id JOIN courses c ON c.id=e.course_id "
                                   "WHERE e.status='enrolled' ORDER BY e.id").fetchall()
        return render_template("training.html", courses=courses, mine=mine, pending=pending)

    @app.post("/training/<int:cid>/enroll")
    @require_auth()
    def training_enroll(cid):
        u = current_user()
        if db().execute("SELECT 1 FROM courses WHERE id=?", (cid,)).fetchone() is None:
            abort(404)
        try:
            db().execute("INSERT INTO enrollments(course_id,user_id,ts) VALUES(?,?,?)", (cid, u["id"], app.clock()))
            db().commit()
            log("course_enroll", u["username"], f"course={cid}")
        except sqlite3.IntegrityError:
            pass
        return redirect(url_for("training"))

    @app.post("/training/new")
    @require_auth("sim_admin")
    def course_new():
        title, desc, hours = clean("title", 120), clean("description", 500), request.form.get("hours", type=int)
        if title and desc and hours and 0 < hours <= 400:
            try:
                db().execute("INSERT INTO courses(title,description,hours) VALUES(?,?,?)", (title, desc, hours))
                db().commit()
                log("course_created", current_user()["username"], title)
            except sqlite3.IntegrityError:
                flash("Ya hay un curso con ese nombre.", "error")
        else:
            flash("Escribe un título, una descripción y las horas (de 1 a 400).", "error")
        return redirect(url_for("training"))

    @app.post("/training/enrollment/<int:eid>/complete")
    @require_auth("sim_admin")
    def enrollment_complete(eid):
        db().execute("UPDATE enrollments SET status='completed' WHERE id=?", (eid,))
        db().commit()
        log("course_completed", current_user()["username"], f"enrollment={eid}")
        return redirect(url_for("training"))

    # =================== administration ===================
    @app.route("/admin/clients", methods=["GET", "POST"])
    @require_auth("sim_admin")
    def admin_clients():
        if request.method == "POST":
            name = clean("name", 120)
            if name:
                try:
                    db().execute("INSERT INTO clients(name,created) VALUES(?,?)", (name, app.clock()))
                    db().commit()
                    log("client_created", current_user()["username"], name)
                except sqlite3.IntegrityError:
                    flash("Ese cliente ya existe.", "error")
        return render_template("admin_clients.html", clients=clients())

    @app.route("/admin/users", methods=["GET", "POST"])
    @require_auth("sim_admin")
    def admin_users():
        me = current_user()
        if request.method == "POST":
            username, pw, role = clean("username", 32), request.form.get("password", ""), request.form.get("role")
            cid = request.form.get("client_id", type=int)
            if role in CLIENT and db().execute("SELECT 1 FROM clients WHERE id=?", (cid,)).fetchone() is None:
                flash("Los usuarios de cliente necesitan un cliente.", "error")
            elif role not in ROLES or not (3 <= len(username) <= 32 and username.replace("_", "").isalnum()):
                flash("Escribe un usuario de 3 a 32 caracteres (letras, números o _) y elige un rol.", "error")
            elif len(pw) < 12:
                flash("La contraseña inicial debe tener al menos 12 caracteres.", "error")
            else:
                try:
                    app.create_user(username, pw, role, cid if role in CLIENT else None, must_change=True)
                    log("user_created", me["username"], f"{username} role={role}")
                    flash(f"Creamos al usuario {username}. Al entrar tendrá que cambiar su contraseña y activar el 2FA.", "ok")
                except sqlite3.IntegrityError:
                    flash("Ese usuario ya existe.", "error")
        rows = db().execute("SELECT u.*, c.name AS client FROM users u LEFT JOIN clients c ON c.id=u.client_id "
                            "ORDER BY u.username").fetchall()
        return render_template("admin_users.html", rows=rows, clients=clients(), roles=ROLES)

    @app.post("/admin/users/<int:uid>/reset2fa")
    @require_auth("sim_admin")
    def admin_reset2fa(uid):
        u = db().execute("SELECT username FROM users WHERE id=?", (uid,)).fetchone()
        if u is None:
            abort(404)
        db().execute("UPDATE users SET totp_seed=?,totp_confirmed=0,last_step=0 WHERE id=?",
                     (app.new_seed_token(), uid))
        db().execute("DELETE FROM recovery WHERE user_id=?", (uid,))
        db().commit()
        log("2fa_reset", current_user()["username"], f"target={u['username']}")
        flash(f"Reiniciamos el 2FA de {u['username']}. Tendrá que activarlo otra vez.", "ok")
        return redirect(url_for("admin_users"))

    @app.post("/admin/users/<int:uid>/unlock")
    @require_auth("sim_admin")
    def admin_unlock(uid):
        db().execute("UPDATE users SET fails=0,locked_until=0 WHERE id=?", (uid,))
        db().commit()
        log("account_unlocked", current_user()["username"], f"uid={uid}")
        return redirect(url_for("admin_users"))

    @app.get("/admin/audit")
    @require_auth("sim_admin")
    def admin_audit():
        q = request.args.get("q", "").strip()[:60]
        like = f"%{q}%"
        rows = db().execute("SELECT * FROM audit WHERE ?='' OR event LIKE ? OR username LIKE ? OR ip LIKE ? "
                            "ORDER BY id DESC LIMIT 300", (q, like, like, like)).fetchall()
        return render_template("admin_audit.html", rows=rows, q=q)
