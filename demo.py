"""Datos de demostración (ficticios). Solo se cargan con SIM_DEMO=1 y una base sin clientes."""
import hashlib
import json
import os
import sqlite3

DEMO_PASSWORD = "Demo-Portal-2026"
CLINICA = "Clínica San Mateo"
TRANSPORTES = "Transportes Valle Verde"

DEMO_ACCOUNTS = [
    {"username": u, "role": r, "password": DEMO_PASSWORD, "client": c}
    for u, r, c in (("admin", "sim_admin", None), ("lucia", "consultant", None),
                    ("diego", "forensic", None), ("sofia", "forensic", None),
                    ("ana", "client_admin", CLINICA), ("leo", "client_reader", CLINICA),
                    ("ines", "client_admin", TRANSPORTES))
]

HOUR, DAY = 3600.0, 86400.0


def make_pdf(title, lines):
    """Tiny single-page PDF (Helvetica, WinAnsi) with a title and a few lines of text."""
    def esc(t):
        bs = chr(92)
        return t.replace(bs, bs * 2).replace("(", bs + "(").replace(")", bs + ")")
    body = ["BT /F1 16 Tf 56 780 Td (%s) Tj ET" % esc(title)]
    y = 750
    for line in lines:
        body.append("BT /F1 11 Tf 56 %d Td (%s) Tj ET" % (y, esc(line)))
        y -= 20
    stream = "\n".join(body).encode("cp1252")
    objs = [b"<< /Type /Catalog /Pages 2 0 R >>",
            b"<< /Type /Pages /Kids [3 0 R] /Count 1 >>",
            b"<< /Type /Page /Parent 2 0 R /MediaBox [0 0 595 842] /Contents 4 0 R "
            b"/Resources << /Font << /F1 5 0 R >> >> >>",
            b"<< /Length %d >>\nstream\n" % len(stream) + stream + b"\nendstream",
            b"<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica /Encoding /WinAnsiEncoding >>"]
    out, offsets = bytearray(b"%PDF-1.4\n"), []
    for i, o in enumerate(objs, 1):
        offsets.append(len(out))
        out += b"%d 0 obj\n" % i + o + b"\nendobj\n"
    xref = len(out)
    out += b"xref\n0 %d\n0000000000 65535 f \n" % (len(objs) + 1)
    for off in offsets:
        out += b"%010d 00000 n \n" % off
    out += b"trailer\n<< /Size %d /Root 1 0 R >>\nstartxref\n%d\n%%%%EOF\n" % (len(objs) + 1, xref)
    return bytes(out)


def sha(data):
    return hashlib.sha256(data).hexdigest()


def seed(app):
    """Idempotent: does nothing when the database already has clients."""
    path, now = app.config["DB_PATH"], float(app.clock())
    con = sqlite3.connect(path)
    con.row_factory = sqlite3.Row
    try:
        if con.execute("SELECT COUNT(*) FROM clients").fetchone()[0]:
            return False
        with con:
            cid = {n: con.execute("INSERT INTO clients(name,created) VALUES(?,?)",
                                  (n, now - 90 * DAY)).lastrowid for n in (CLINICA, TRANSPORTES)}
        uid = {}
        for a in DEMO_ACCOUNTS:                  # create_user uses its own connection
            if con.execute("SELECT 1 FROM users WHERE username=?", (a["username"],)).fetchone() is None:
                app.create_user(a["username"], a["password"], a["role"], cid.get(a["client"]))
            uid[a["username"]] = con.execute("SELECT id FROM users WHERE username=?",
                                             (a["username"],)).fetchone()["id"]
        with con:
            _load(app, con, now, cid, uid)
        return True
    finally:
        con.close()


def _load(app, con, now, cid, uid):
    def ins(sql, args):
        return con.execute(sql, args).lastrowid

    def store(data):
        name = os.urandom(16).hex() + ".bin"
        with open(os.path.join(app.config["FILES_DIR"], name), "wb") as fh:
            fh.write(app.vault.encrypt(data))
        return name

    # ---- entregables ----
    docs = [
        (CLINICA, "Revisión de red perimetral", 1, "revision-red-perimetral-v1.pdf", 40, "lucia",
         ["Alcance: firewall, VPN y segmentación de la red de la clínica.",
          "Hallazgo 1: el puerto de administración del firewall estaba abierto a Internet.",
          "Hallazgo 2: la red de visitas llegaba hasta el servidor de expedientes.",
          "Recomendación: cerrar el acceso externo y separar la red de visitas."]),
        (CLINICA, "Revisión de red perimetral", 2, "revision-red-perimetral-v2.pdf", 6, "lucia",
         ["Versión 2: se verificaron las correcciones de los hallazgos 1 y 2.",
          "El puerto de administración ya no responde desde Internet.",
          "La red de visitas quedó aislada en su propia VLAN.",
          "Pendiente: renovar el certificado de la VPN antes de fin de mes."]),
        (CLINICA, "Resultados de la prueba de correos falsos", 1, "prueba-correos-falsos.pdf", 20, "lucia",
         ["Se enviaron 60 correos de prueba al personal administrativo.",
          "11 personas abrieron el enlace y 4 escribieron su contraseña.",
          "Recomendación: una plática corta de 30 minutos por área."]),
        (TRANSPORTES, "Plan de respaldo y recuperación", 1, "plan-respaldo-recuperacion.pdf", 28, "lucia",
         ["Los respaldos de la base de rutas se hacen cada noche.",
          "Nunca se había probado una restauración completa.",
          "Se propone una prueba de restauración cada trimestre."]),
        (TRANSPORTES, "Resumen del trimestre", 1, "resumen-trimestre.pdf", 12, "diego",
         ["Se atendieron 9 tickets y 2 alertas del monitoreo.",
          "Ninguna alerta crítica quedó abierta al cierre del trimestre."]),
    ]
    did = {}
    for client, title, ver, fname, days_ago, by, lines in docs:
        data = make_pdf(f"{title} (versión {ver})", [client] + lines)
        did[(title, ver)] = ins(
            "INSERT INTO deliverables(client_id,title,version,filename,size,sha256,stored,uploaded_by,ts)"
            " VALUES(?,?,?,?,?,?,?,?,?)",
            (cid[client], title, ver, fname, len(data), sha(data), store(data), uid[by], now - days_ago * DAY))
    for key, user, kind, ago in (
            (("Revisión de red perimetral", 1), "ana", "download", 39 * DAY),
            (("Revisión de red perimetral", 1), "ana", "ack", 39 * DAY - HOUR),
            (("Revisión de red perimetral", 1), "leo", "download", 38 * DAY),
            (("Revisión de red perimetral", 2), "leo", "download", 5 * DAY),
            (("Plan de respaldo y recuperación", 1), "ines", "download", 27 * DAY),
            (("Plan de respaldo y recuperación", 1), "ines", "ack", 27 * DAY - HOUR)):
        ins("INSERT INTO receipts(deliverable_id,user_id,kind,ts,ip) VALUES(?,?,?,?,?)",
            (did[key], uid[user], kind, now - ago, "192.0.2.10"))

    # ---- tickets ----
    tickets = [
        (CLINICA, "request", "high", "No puedo abrir el informe en el celular", "ana", "open", 3 * DAY,
         "Al descargar el informe en mi teléfono no se abre. ¿Pueden revisarlo?",
         [("lucia", "Gracias, Ana. En computadora sí abre. Hoy te mandamos una versión para celular.")]),
        (CLINICA, "request", "medium", "Alta de dos personas nuevas en el portal", "leo", "in_progress", 8 * DAY,
         "Entran dos compañeras al área de sistemas y necesitan acceso de lectura.",
         [("lucia", "Recibido. Necesitamos sus correos para crear los usuarios."),
          ("leo", "Te los paso por el chat de siempre.")]),
        (TRANSPORTES, "request", "low", "Duda sobre la frecuencia de los respaldos", "ines", "closed", 20 * DAY,
         "¿Cada cuándo recomiendan probar la restauración?",
         [("lucia", "Una vez por trimestre. Quedó escrito en el plan de respaldo."),
          ("ines", "Perfecto, gracias.")]),
        (TRANSPORTES, "request", "critical", "El sistema de rutas no responde", "ines", "open", 6 * HOUR,
         "Desde las 7 de la mañana el sistema de rutas marca error al guardar.",
         [("diego", "Ya estamos revisando el servidor. Te avisamos en cuanto sepamos algo.")]),
        (CLINICA, "alert", "high", "Muchos intentos fallidos de acceso a la VPN", None, "open", 2 * HOUR,
         "Se detectaron 140 intentos fallidos desde una misma dirección en 10 minutos.", []),
        (TRANSPORTES, "alert", "medium", "Disco del servidor de archivos al 88 %", None, "in_progress", 1 * DAY,
         "El volumen de documentos pasó del 85 % de uso.",
         [("diego", "Vamos a limpiar archivos temporales y a revisar cómo crece.")]),
    ]
    for client, kind, sev, title, author, status, ago, body, comments in tickets:
        tid = ins("INSERT INTO tickets(client_id,kind,severity,title,body,status,created_by,ts,updated)"
                  " VALUES(?,?,?,?,?,?,?,?,?)",
                  (cid[client], kind, sev, title, body, status, uid[author] if author else None,
                   now - ago, now - ago / 2))
        for i, (who, text) in enumerate(comments, 1):
            ins("INSERT INTO ticket_comments(ticket_id,user_id,body,ts) VALUES(?,?,?,?)",
                (tid, uid[who], text, now - ago + i * HOUR))

    # ---- evidencia con cadena de custodia (misma fórmula que portal.chain_add) ----
    def chain(eid, steps):
        prev = "0" * 64
        for ts, actor, action, to_user, note in steps:
            ts, actor_id = float(ts), uid[actor]
            to_id = uid[to_user] if to_user else None
            eh = sha(json.dumps([eid, ts, actor_id, action, to_id, note, prev]).encode())
            ins("INSERT INTO custody_log(evidence_id,ts,actor_id,action,to_user,note,prev_hash,entry_hash)"
                " VALUES(?,?,?,?,?,?,?,?)", (eid, ts, actor_id, action, to_id, note, prev, eh))
            prev = eh

    for client, case, desc, fname, text, first, second, days in (
            (CLINICA, "CS-2026-014", "Registro del firewall del día del incidente en la VPN.",
             "firewall-vpn.log", "2026-11-02 03:14 deny tcp 203.0.113.50 -> 10.0.0.1:443\n" * 20,
             "sofia", "diego", 12),
            (TRANSPORTES, "TV-2026-007", "Copia del disco de la laptop de despacho.",
             "laptop-despacho.txt", "Resumen de la imagen del disco, equipo DESP-03.\n" * 15,
             "diego", "sofia", 9)):
        data, t0 = text.encode(), now - days * DAY
        eid = ins("INSERT INTO evidence(client_id,case_ref,description,filename,size,sha256,stored,custodian_id,ts)"
                  " VALUES(?,?,?,?,?,?,?,?,?)",
                  (cid[client], case, desc, fname, len(data), sha(data), store(data), uid[second], t0))
        chain(eid, [(t0, first, "registered", None, f"sha256={sha(data)}"),
                    (t0 + 2 * HOUR, first, "transfer", second, "Pasa al análisis en laboratorio."),
                    (t0 + DAY, second, "verify_ok", None, f"sha256={sha(data)}")])

    # ---- autorizaciones (misma fórmula de terms_hash que portal.authorization_new) ----
    auths = [
        (CLINICA, "Prueba de intrusión a la aplicación de citas", "pending", "lucia", None, 2 * DAY, 10 * DAY,
         18 * DAY, "Aplicación web de citas médicas, solo en horario nocturno.", "citas.clinicasanmateo.example",
         "Dra. Paula Reyes, 55 5550 0101"),
        (CLINICA, "Revisión de la red inalámbrica", "accepted", "lucia", "ana", 20 * DAY, -2 * DAY, 3 * DAY,
         "Redes Wi-Fi de recepción y consultorios.", "Redes SM-Recepcion y SM-Consultorios",
         "Ing. Marco Salas, 55 5550 0102"),
        (TRANSPORTES, "Prueba de correos falsos al área de despacho", "revoked", "lucia", "lucia", 30 * DAY,
         -20 * DAY, -15 * DAY, "Correos de prueba a 15 personas de despacho.", "Cuentas del dominio de la empresa",
         "Elena Cruz, 33 5550 0103"),
    ]
    for client, title, status, author, decider, made, w0, w1, scope, assets, contact in auths:
        start, end = float(now + w0), float(now + w1)
        fields = {"title": title, "scope": scope, "assets": assets, "emergency_contact": contact}
        terms = sha(json.dumps([cid[client], fields, start, end], sort_keys=True).encode())
        ins("INSERT INTO authorizations(client_id,title,scope,assets,window_start,window_end,emergency_contact,"
            "terms_hash,status,created_by,ts,decided_by,decided_ts) VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?)",
            (cid[client], title, scope, assets, start, end, contact, terms, status, uid[author], now - made,
             uid[decider] if decider else None, now - made + DAY if decider else None))

    # ---- cursos ----
    course = {r["title"]: r["id"] for r in con.execute("SELECT id,title FROM courses")}
    for user, title, status, ago in (("ana", "Seguridad lógica", "enrolled", 4 * DAY),
                                     ("leo", "Linux I", "completed", 30 * DAY),
                                     ("diego", "Taller de virus en vivo", "enrolled", 6 * DAY),
                                     ("ines", "Seguridad lógica", "enrolled", 2 * DAY)):
        ins("INSERT INTO enrollments(course_id,user_id,status,ts) VALUES(?,?,?,?)",
            (course[title], uid[user], status, now - ago))

    # ---- bitácora ----
    for ago, user, event, ip, detail in (
            (5 * DAY, "ana", "password_ok", "192.0.2.21", ""), (5 * DAY, "ana", "2fa_ok", "192.0.2.21", ""),
            (5 * DAY, "leo", "deliverable_download", "192.0.2.22", "id=2"),
            (2 * DAY, "lucia", "ticket_comment", "192.0.2.30", "id=1"),
            (1 * DAY, "diego", "evidence_verify", "192.0.2.31", "id=1 match=True"),
            (3 * HOUR, "ines", "ticket_created", "192.0.2.40", "id=4"),
            (2 * HOUR, None, "alert_received", None, "ticket=5 sev=high")):
        ins("INSERT INTO audit(ts,username,event,ip,detail) VALUES(?,?,?,?,?)",
            (now - ago, user, event, ip, detail))
