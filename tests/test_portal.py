import io
import os
import re
import shutil
import sqlite3
import tempfile
import unittest

import totp
from app import create_app

PW = "contrasena-larga-123"
ALERT_TOKEN = "t" * 40


class Portal(unittest.TestCase):
    def setUp(self):
        fd, self.path = tempfile.mkstemp(suffix=".db")
        os.close(fd)
        self.now = 1_700_000_000.0
        os.environ["SIM_ALERT_TOKEN"] = ALERT_TOKEN
        self.app = create_app(self.path, clock=lambda: self.now)
        self.app.testing = True
        con = sqlite3.connect(self.path)
        with con:
            con.execute("INSERT INTO clients(id,name,created) VALUES(1,'Acme',0),(2,'Globex',0)")
        con.close()
        for name, role, cid in (("admin", "sim_admin", None), ("consul", "consultant", None),
                                ("foren", "forensic", None), ("foren2", "forensic", None),
                                ("acme_admin", "client_admin", 1), ("acme_read", "client_reader", 1),
                                ("globex_admin", "client_admin", 2)):
            self.app.create_user(name, PW, role, cid)
            con = sqlite3.connect(self.path)
            with con:
                con.execute("UPDATE users SET totp_confirmed=1 WHERE username=?", (name,))
            con.close()
        self.clients = {}

    def tearDown(self):
        os.environ.pop("SIM_ALERT_TOKEN", None)
        os.remove(self.path)
        shutil.rmtree(self.path + ".files", ignore_errors=True)

    # ---- helpers ----
    def csrf(self, c, url="/panel"):
        html = c.get(url).get_data(as_text=True)
        return re.search(r'name="csrf" value="([0-9a-f]+)"', html).group(1)

    def login(self, name):
        c = self.app.test_client()
        c.post("/login", data={"username": name, "password": PW, "csrf": self.csrf(c, "/login")})
        con = sqlite3.connect(self.path)
        enc = con.execute("select totp_seed from users where username=?", (name,)).fetchone()[0]
        con.close()
        seed = self.app.vault.decrypt(enc.encode()).decode()
        self.now += 30
        c.post("/verify", data={"code": totp.code_at(seed, self.now), "csrf": self.csrf(c, "/verify")})
        self.assertEqual(c.get("/panel").status_code, 200, name)
        return c

    def as_(self, name):
        if name not in self.clients:
            self.clients[name] = self.login(name)
        return self.clients[name]

    def post(self, name, url, data=None, page="/panel", **kw):
        c = self.as_(name)
        data = dict(data or {})
        data["csrf"] = self.csrf(c, page)
        return c.post(url, data=data, **kw)

    def upload(self, name, url, fields, content=b"contenido secreto", fname="informe.pdf", page="/panel"):
        fields = dict(fields, file=(io.BytesIO(content), fname))
        return self.post(name, url, fields, page=page, content_type="multipart/form-data")

    def one(self, sql, *args):
        con = sqlite3.connect(self.path)
        try:
            return con.execute(sql, args).fetchone()
        finally:
            con.close()

    def publish(self, client_id=1, title="Pentest Q4", content=b"hallazgos criticos"):
        self.upload("consul", "/deliverables/new", {"client_id": client_id, "title": title}, content)
        return self.one("select max(id) from deliverables")[0]

    # ---- deliverables ----
    def test_publish_download_hash_and_receipt(self):
        did = self.publish()
        r = self.as_("acme_read").get(f"/deliverables/{did}/download")
        self.assertEqual(r.data, b"hallazgos criticos")
        self.assertIn("attachment", r.headers["Content-Disposition"])
        import hashlib
        self.assertEqual(self.one("select sha256 from deliverables where id=?", did)[0],
                         hashlib.sha256(b"hallazgos criticos").hexdigest())
        self.assertEqual(self.one("select count(*) from receipts where kind='download'")[0], 1)
        self.post("acme_read", f"/deliverables/{did}/ack")
        self.assertEqual(self.one("select count(*) from receipts where kind='ack'")[0], 1)

    def test_file_is_encrypted_on_disk(self):
        did = self.publish(content=b"TEXTO-EN-CLARO-UNICO")
        stored = self.one("select stored from deliverables where id=?", did)[0]
        raw = open(os.path.join(self.path + ".files", stored), "rb").read()
        self.assertNotIn(b"TEXTO-EN-CLARO-UNICO", raw)

    def test_versions_increment(self):
        self.publish()
        did = self.publish(content=b"v2")
        self.assertEqual(self.one("select version from deliverables where id=?", did)[0], 2)

    def test_client_cannot_see_other_client_deliverable(self):
        did = self.publish(client_id=1)
        self.assertEqual(self.as_("globex_admin").get(f"/deliverables/{did}").status_code, 404)
        self.assertEqual(self.as_("globex_admin").get(f"/deliverables/{did}/download").status_code, 404)
        self.assertEqual(self.post("globex_admin", f"/deliverables/{did}/ack").status_code, 404)
        self.assertNotIn("Pentest Q4", self.as_("globex_admin").get("/deliverables").get_data(as_text=True))
        self.assertIn("Pentest Q4", self.as_("acme_admin").get("/deliverables").get_data(as_text=True))

    def test_client_cannot_publish(self):
        r = self.upload("acme_admin", "/deliverables/new", {"title": "x"})
        self.assertEqual(r.status_code, 403)
        self.assertEqual(self.as_("acme_admin").get("/deliverables/new").status_code, 403)

    def test_tampered_file_is_detected(self):
        did = self.publish()
        stored = self.one("select stored from deliverables where id=?", did)[0]
        path = os.path.join(self.path + ".files", stored)
        data = self.app.vault.decrypt(open(path, "rb").read())
        open(path, "wb").write(self.app.vault.encrypt(data + b"x"))
        self.assertEqual(self.as_("acme_read").get(f"/deliverables/{did}/download").status_code, 500)

    def test_empty_upload_rejected(self):
        self.upload("consul", "/deliverables/new", {"client_id": 1, "title": "vacio"}, content=b"")
        self.assertEqual(self.one("select count(*) from deliverables")[0], 0)

    # ---- tickets & alerts ----
    def test_ticket_flow_and_isolation(self):
        self.post("acme_read", "/tickets/new", {"severity": "high", "title": "Acceso raro", "body": "detalle"})
        tid = self.one("select id from tickets")[0]
        self.assertEqual(self.as_("globex_admin").get(f"/tickets/{tid}").status_code, 404)
        self.post("consul", f"/tickets/{tid}", {"status": "in_progress", "body": "revisando"})
        self.assertEqual(self.one("select status from tickets where id=?", tid)[0], "in_progress")
        self.post("acme_read", f"/tickets/{tid}", {"status": "closed", "body": "gracias"})   # clients can't change status
        self.assertEqual(self.one("select status from tickets where id=?", tid)[0], "in_progress")
        self.assertEqual(self.one("select count(*) from ticket_comments")[0], 2)

    def test_client_cannot_open_ticket_for_other_client(self):
        self.post("acme_read", "/tickets/new", {"client_id": 2, "severity": "low", "title": "t", "body": "b"})
        self.assertEqual(self.one("select client_id from tickets")[0], 1)

    def alert(self, token=ALERT_TOKEN, **body):
        payload = {"client": "Acme", "severity": "critical", "title": "IDS: escaneo", "detail": "10.0.0.5"}
        payload.update(body)
        headers = {"Authorization": f"Bearer {token}"} if token else {}
        return self.app.test_client().post("/api/v1/alerts", json=payload, headers=headers)

    def test_alert_api(self):
        self.assertEqual(self.alert().status_code, 201)
        self.assertEqual(self.one("select kind,severity from tickets")[:2], ("alert", "critical"))
        self.assertEqual(self.alert(token="mal").status_code, 401)
        self.assertEqual(self.alert(token=None).status_code, 401)
        self.assertEqual(self.alert(client="Nadie").status_code, 422)
        self.assertEqual(self.alert(severity="x").status_code, 422)
        self.assertEqual(self.one("select count(*) from tickets")[0], 1)

    def test_alert_api_disabled_without_token(self):
        del os.environ["SIM_ALERT_TOKEN"]
        self.assertEqual(self.alert().status_code, 503)

    # ---- custody ----
    def register_evidence(self, content=b"imagen forense"):
        self.upload("foren", "/custody/new", {"client_id": 1, "case_ref": "CASO-1", "description": "disco"}, content)
        return self.one("select max(id) from evidence")[0]

    def test_custody_chain_transfer_and_verify(self):
        eid = self.register_evidence()
        page = self.as_("foren").get(f"/custody/{eid}").get_data(as_text=True)
        self.assertIn("Cadena íntegra", page)
        uid2 = self.one("select id from users where username='foren2'")[0]
        self.post("foren", f"/custody/{eid}/transfer", {"to": uid2, "note": "entrega"})
        self.assertEqual(self.one("select custodian_id from evidence")[0], uid2)
        # previous custodian can no longer transfer
        r = self.post("foren", f"/custody/{eid}/transfer", {"to": 1, "note": "x"})
        self.assertEqual(r.status_code, 403)
        self.upload("foren2", f"/custody/{eid}/verify", {}, content=b"imagen forense")
        self.upload("foren2", f"/custody/{eid}/verify", {}, content=b"otra cosa")
        con = sqlite3.connect(self.path)
        actions = [r[0] for r in con.execute("select action from custody_log order by id")]
        con.close()
        self.assertEqual(actions, ["registered", "transfer", "verify_ok", "verify_MISMATCH"])

    def test_custody_tamper_detected(self):
        eid = self.register_evidence()
        uid2 = self.one("select id from users where username='foren2'")[0]
        self.post("foren", f"/custody/{eid}/transfer", {"to": uid2, "note": "ok"})
        con = sqlite3.connect(self.path)
        with con:
            con.execute("UPDATE custody_log SET note='editado' WHERE action='transfer'")
        con.close()
        page = self.as_("foren").get(f"/custody/{eid}").get_data(as_text=True)
        self.assertIn("CADENA ALTERADA", page)

    def test_custody_permissions(self):
        eid = self.register_evidence()
        self.assertEqual(self.upload("consul", "/custody/new", {"client_id": 1, "case_ref": "x", "description": "y"}).status_code, 403)
        self.assertEqual(self.as_("acme_admin").get(f"/custody/{eid}/download").status_code, 403)
        self.assertEqual(self.as_("acme_admin").get(f"/custody/{eid}").status_code, 200)     # may read own
        self.assertEqual(self.as_("globex_admin").get(f"/custody/{eid}").status_code, 404)
        self.assertEqual(self.as_("foren").get(f"/custody/{eid}/download").data, b"imagen forense")

    # ---- authorizations ----
    def make_auth(self, start="2023-11-14T22:00", end="2023-11-30T22:00"):
        self.post("consul", "/authorizations/new", {
            "client_id": 1, "title": "Pentest web", "scope": "app.acme.mx", "assets": "10.0.0.0/24",
            "window_start": start, "window_end": end, "emergency_contact": "Ana 555-0000"})
        return self.one("select max(id) from authorizations")[0]

    def test_authorization_acceptance_requires_client_admin_and_password(self):
        aid = self.make_auth()
        self.assertEqual(self.post("acme_read", f"/authorizations/{aid}/decide",
                                   {"decision": "accepted", "password": PW}).status_code, 403)
        self.assertEqual(self.post("globex_admin", f"/authorizations/{aid}/decide",
                                   {"decision": "accepted", "password": PW}).status_code, 404)
        self.post("acme_admin", f"/authorizations/{aid}/decide", {"decision": "accepted", "password": "mala"})
        self.assertEqual(self.one("select status from authorizations")[0], "pending")
        self.post("acme_admin", f"/authorizations/{aid}/decide", {"decision": "accepted", "password": PW})
        self.assertEqual(self.one("select status from authorizations")[0], "accepted")
        self.post("acme_admin", f"/authorizations/{aid}/decide", {"decision": "rejected", "password": PW})
        self.assertEqual(self.one("select status from authorizations")[0], "accepted")   # decided once

    def test_authorization_validation_and_revoke(self):
        self.post("consul", "/authorizations/new", {
            "client_id": 1, "title": "t", "scope": "s", "assets": "a",
            "window_start": "2023-11-30T22:00", "window_end": "2023-11-14T22:00", "emergency_contact": "c"})
        self.assertEqual(self.one("select count(*) from authorizations")[0], 0)
        aid = self.make_auth()
        self.post("consul", f"/authorizations/{aid}/revoke")
        self.assertEqual(self.one("select status from authorizations")[0], "revoked")

    def test_expired_window_cannot_be_accepted(self):
        aid = self.make_auth(start="2020-01-01T00:00", end="2020-01-02T00:00")
        self.post("acme_admin", f"/authorizations/{aid}/decide", {"decision": "accepted", "password": PW})
        self.assertEqual(self.one("select status from authorizations")[0], "pending")

    # ---- training ----
    def test_training(self):
        self.assertGreaterEqual(self.one("select count(*) from courses")[0], 5)
        cid = self.one("select id from courses limit 1")[0]
        self.post("acme_read", f"/training/{cid}/enroll")
        self.post("acme_read", f"/training/{cid}/enroll")                       # idempotent
        self.assertEqual(self.one("select count(*) from enrollments")[0], 1)
        eid = self.one("select id from enrollments")[0]
        self.assertEqual(self.post("acme_read", f"/training/enrollment/{eid}/complete").status_code, 403)
        self.post("admin", f"/training/enrollment/{eid}/complete")
        self.assertEqual(self.one("select status from enrollments")[0], "completed")
        self.assertEqual(self.post("consul", "/training/new", {"title": "x", "description": "y", "hours": 3}).status_code, 403)

    # ---- admin ----
    def test_admin_only_pages(self):
        for url in ("/admin/users", "/admin/clients", "/admin/audit"):
            for who in ("consul", "foren", "acme_admin"):
                self.assertEqual(self.as_(who).get(url).status_code, 403, (url, who))
            self.assertEqual(self.as_("admin").get(url).status_code, 200, url)

    def test_admin_creates_user_must_change_password(self):
        self.post("admin", "/admin/users", {"username": "nuevo", "password": "inicial-largo-123",
                                            "role": "client_reader", "client_id": 2})
        row = self.one("select role,client_id,must_change from users where username='nuevo'")
        self.assertEqual(row, ("client_reader", 2, 1))
        self.post("admin", "/admin/users", {"username": "sinclient", "password": "inicial-largo-123",
                                            "role": "client_admin"})
        self.assertIsNone(self.one("select 1 from users where username='sinclient'"))

    def test_must_change_password_blocks_modules(self):
        con = sqlite3.connect(self.path)
        with con:
            con.execute("UPDATE users SET must_change=1 WHERE username='acme_read'")
        con.close()
        c = self.login_raw("acme_read")
        self.assertEqual(c.get("/deliverables").headers["Location"], "/password")
        c.post("/password", data={"current": PW, "new": "otra-contrasena-nueva", "csrf": self.csrf(c, "/password")})
        self.assertEqual(c.get("/deliverables").status_code, 200)

    def login_raw(self, name):
        c = self.app.test_client()
        c.post("/login", data={"username": name, "password": PW, "csrf": self.csrf(c, "/login")})
        con = sqlite3.connect(self.path)
        enc = con.execute("select totp_seed from users where username=?", (name,)).fetchone()[0]
        con.close()
        seed = self.app.vault.decrypt(enc.encode()).decode()
        self.now += 30
        c.post("/verify", data={"code": totp.code_at(seed, self.now), "csrf": self.csrf(c, "/verify")})
        return c

    def test_password_change_rules(self):
        c = self.as_("acme_read")
        for cur, new in (("mala", "otra-contrasena-nueva"), (PW, "corta"), (PW, PW)):
            c.post("/password", data={"current": cur, "new": new, "csrf": self.csrf(c, "/password")})
            self.assertEqual(self.one("select pw_hash from users where username='acme_read'")[0] is not None, True)
        from werkzeug.security import check_password_hash
        h = self.one("select pw_hash from users where username='acme_read'")[0]
        self.assertTrue(check_password_hash(h, PW))                     # none of the 3 bad attempts changed it
        c.post("/password", data={"current": PW, "new": "otra-contrasena-nueva", "csrf": self.csrf(c, "/password")})
        h = self.one("select pw_hash from users where username='acme_read'")[0]
        self.assertTrue(check_password_hash(h, "otra-contrasena-nueva"))

    def test_reset_2fa(self):
        uid = self.one("select id from users where username='acme_read'")[0]
        self.post("admin", f"/admin/users/{uid}/reset2fa")
        self.assertEqual(self.one("select totp_confirmed from users where id=?", uid)[0], 0)

    def test_unauthenticated_and_pending_blocked_everywhere(self):
        c = self.app.test_client()
        for url in ("/deliverables", "/tickets", "/custody", "/authorizations", "/training",
                    "/admin/users", "/deliverables/1/download", "/custody/1"):
            self.assertEqual(c.get(url).status_code, 302, url)
        c.post("/login", data={"username": "admin", "password": PW, "csrf": self.csrf(c, "/login")})
        for url in ("/deliverables", "/admin/users", "/custody/new"):      # only factor 1 done
            r = c.get(url)
            self.assertEqual((r.status_code, r.headers["Location"]), (302, "/login"), url)

    def test_upload_requires_csrf(self):
        c = self.as_("consul")
        r = c.post("/deliverables/new", data={"client_id": 1, "title": "x", "file": (io.BytesIO(b"a"), "a.txt")},
                   content_type="multipart/form-data")
        self.assertEqual(r.status_code, 400)

    def test_large_body_on_normal_route_rejected(self):
        c = self.as_("acme_read")
        r = c.post("/tickets/new", data={"csrf": self.csrf(c), "body": "x" * 20000})
        self.assertEqual(r.status_code, 413)

    def test_html_is_escaped(self):
        self.post("acme_read", "/tickets/new", {"severity": "low", "title": "<script>alert(1)</script>", "body": "b"})
        html = self.as_("consul").get("/tickets").get_data(as_text=True)
        self.assertNotIn("<script>alert(1)</script>", html)


if __name__ == "__main__":
    unittest.main()
