import hashlib
import json
import os
import shutil
import sqlite3
import tempfile
import unittest
from unittest import mock

import flask

import demo
import portal
import setup
import totp
from app import create_app


class Base(unittest.TestCase):
    env = {}

    def setUp(self):
        fd, self.path = tempfile.mkstemp(suffix=".db")
        os.close(fd)
        self.now = 1_700_000_000.0
        patcher = mock.patch.dict(os.environ, self.env)
        patcher.start()
        self.addCleanup(patcher.stop)
        for k in ("SIM_DEMO", "SIM_DEMO_SHOW_CODE"):
            if k not in self.env:
                os.environ.pop(k, None)
        self.app = create_app(self.path, clock=lambda: self.now)
        self.app.testing = True

    def tearDown(self):
        os.remove(self.path)
        shutil.rmtree(self.path + ".files", ignore_errors=True)

    def q(self, sql, *args):
        con = sqlite3.connect(self.path)
        con.row_factory = sqlite3.Row
        try:
            return con.execute(sql, args).fetchall()
        finally:
            con.close()


class DemoOff(Base):
    def test_nothing_seeded_without_flag(self):
        self.assertEqual(self.q("SELECT COUNT(*) FROM clients")[0][0], 0)
        self.assertEqual(self.q("SELECT COUNT(*) FROM users")[0][0], 0)

    def test_context_hides_demo(self):
        with self.app.test_request_context("/login"):
            ctx = {}
            self.app.update_template_context(ctx)
            self.assertEqual(ctx["demo"], {"enabled": False, "show_code": False, "accounts": []})
            self.assertEqual(ctx["server_now"], self.now)

    def test_code_not_passed_without_flag(self):
        self.app.create_user("u1", "contrasena-larga-123", "sim_admin")
        sent = []
        with flask.template_rendered.connected_to(lambda s, template, context, **kw: sent.append(context), self.app):
            c = self.app.test_client()
            with c.session_transaction() as s:
                s.update(stage="enroll", uid=1, t=self.now, csrf="x")
            c.get("/enroll")
        self.assertTrue(sent)
        self.assertNotIn("demo_code", sent[0])


class DemoOn(Base):
    env = {"SIM_DEMO": "1", "SIM_DEMO_SHOW_CODE": "1"}

    def test_seed_loads_data_once(self):
        self.assertEqual(self.q("SELECT COUNT(*) FROM clients")[0][0], 2)
        self.assertEqual(self.q("SELECT COUNT(*) FROM users")[0][0], 7)
        self.assertEqual(self.q("SELECT COUNT(*) FROM tickets WHERE kind='alert' AND created_by IS NULL")[0][0], 2)
        self.assertEqual(self.q("SELECT COUNT(*) FROM users WHERE totp_confirmed=1 OR must_change=1")[0][0], 0)
        counts = lambda: [self.q(f"SELECT COUNT(*) FROM {t}")[0][0] for t in
                          ("clients", "users", "deliverables", "tickets", "evidence", "custody_log",
                           "authorizations", "enrollments", "audit")]
        before = counts()
        self.assertFalse(demo.seed(self.app))
        create_app(self.path, clock=lambda: self.now)
        self.assertEqual(counts(), before)

    def test_seed_keeps_existing_user(self):
        os.remove(self.path)
        shutil.rmtree(self.path + ".files", ignore_errors=True)
        with mock.patch.dict(os.environ, {"SIM_DEMO": ""}):
            app = create_app(self.path, clock=lambda: self.now)
        app.create_user("admin", "otra-contrasena-123", "sim_admin")
        old = self.q("SELECT pw_hash FROM users WHERE username='admin'")[0][0]
        self.assertTrue(demo.seed(app))
        self.assertEqual(self.q("SELECT pw_hash FROM users WHERE username='admin'")[0][0], old)
        self.assertEqual(self.q("SELECT COUNT(*) FROM users")[0][0], 7)

    def test_custody_chain_verifies(self):
        eids = [r["id"] for r in self.q("SELECT id FROM evidence")]
        self.assertEqual(len(eids), 2)
        for eid in eids:
            prev = "0" * 64
            rows = self.q("SELECT * FROM custody_log WHERE evidence_id=? ORDER BY id", eid)
            self.assertEqual([r["action"] for r in rows], ["registered", "transfer", "verify_ok"])
            for r in rows:
                eh = hashlib.sha256(json.dumps([r["evidence_id"], r["ts"], r["actor_id"], r["action"],
                                                r["to_user"], r["note"], prev]).encode()).hexdigest()
                self.assertEqual((r["prev_hash"], r["entry_hash"]), (prev, eh))
                prev = eh

    def test_files_are_encrypted_and_match_hash(self):
        for t in ("deliverables", "evidence"):
            for r in self.q(f"SELECT stored, sha256 FROM {t}"):
                raw = open(os.path.join(self.app.config["FILES_DIR"], r["stored"]), "rb").read()
                data = self.app.vault.decrypt(raw)
                self.assertEqual(hashlib.sha256(data).hexdigest(), r["sha256"])
        pdf = self.app.vault.decrypt(open(os.path.join(
            self.app.config["FILES_DIR"], self.q("SELECT stored FROM deliverables")[0][0]), "rb").read())
        self.assertTrue(pdf.startswith(b"%PDF-1.4") and pdf.rstrip().endswith(b"%%EOF"))

    def test_authorization_states_and_terms(self):
        rows = self.q("SELECT * FROM authorizations ORDER BY id")
        self.assertEqual(sorted(r["status"] for r in rows), ["accepted", "pending", "revoked"])
        for r in rows:
            f = {k: r[k] for k in ("title", "scope", "assets")} | {"emergency_contact": r["emergency_contact"]}
            terms = hashlib.sha256(json.dumps([r["client_id"], f, r["window_start"], r["window_end"]],
                                              sort_keys=True).encode()).hexdigest()
            self.assertEqual(r["terms_hash"], terms)

    def test_context_and_code(self):
        with self.app.test_request_context("/login"):
            ctx = {}
            self.app.update_template_context(ctx)
            self.assertTrue(ctx["demo"]["enabled"] and ctx["demo"]["show_code"])
            self.assertEqual(len(ctx["demo"]["accounts"]), 7)
        sent = []
        with flask.template_rendered.connected_to(lambda s, template, context, **kw: sent.append(context), self.app):
            c = self.app.test_client()
            with c.session_transaction() as s:
                s.update(stage="enroll", uid=self.q("SELECT id FROM users WHERE username='ana'")[0][0],
                         t=self.now, csrf="x")
            c.get("/enroll")
        seed = self.app.vault.decrypt(self.q("SELECT totp_seed FROM users WHERE username='ana'")[0][0].encode()).decode()
        self.assertEqual(sent[0]["demo_code"], totp.code_at(seed, self.now))

    def test_pending_items(self):
        con = sqlite3.connect(self.path)
        con.row_factory = sqlite3.Row
        user = lambda n: con.execute("SELECT * FROM users WHERE username=?", (n,)).fetchone()
        with self.app.test_request_context("/"):
            ana, lucia = portal.pending_items(con, user("ana")), portal.pending_items(con, user("lucia"))
            ines = portal.pending_items(con, user("ines"))
        con.close()
        self.assertEqual({i["tag"] for i in ana}, {"autorizacion", "entregable", "ticket"})
        self.assertIn("Informe: Revisión de red perimetral (versión 2)", [i["label"] for i in ana])
        self.assertNotIn("Informe: Revisión de red perimetral (versión 1)", [i["label"] for i in ana])
        self.assertEqual(lucia[0]["tag"], "alerta")
        self.assertLessEqual(len(lucia), 8)
        self.assertNotIn("alerta", {i["tag"] for i in ines})


class Filters(Base):
    def test_filters(self):
        f = self.app.jinja_env.filters
        self.assertEqual(f["rol"]("forensic"), "Analista forense")
        self.assertEqual(f["estado"]("in_progress"), "En proceso")
        self.assertEqual(f["sev"]("critical"), "Crítica")
        self.assertEqual(f["accion"]("verify_MISMATCH"), "Verificación fallida")
        self.assertEqual(f["estado"]("otro"), "otro")
        self.assertEqual(f["dt"](0), "-")

    def test_error_statuses_unchanged(self):
        self.assertEqual(self.app.test_client().get("/no-existe").status_code, 404)
        self.assertEqual(self.app.test_client().post("/login", data={}).status_code, 400)


class SetupDemo(unittest.TestCase):
    def run_setup(self, *runs):
        d = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, d, ignore_errors=True)
        path = os.path.join(d, "envfile")
        with mock.patch.object(setup, "PATH", path), mock.patch("builtins.print"):
            for a in runs:
                setup.main(["setup.py", *a])
        return open(path, encoding="utf-8").read()

    def test_create_with_demo(self):
        text = self.run_setup(["--demo"])
        self.assertIn("SIM_DEMO=1\n", text)
        self.assertIn("SIM_DEMO_SHOW_CODE=1\n", text)
        self.assertIn("SIM_ENV=production\n", text)

    def test_append_is_idempotent_and_keeps_values(self):
        text = self.run_setup([], ["--demo"], ["--demo"])
        self.assertEqual(text.count("SIM_SECRET_KEY="), 1)
        self.assertTrue(text.endswith("SIM_DEMO=1\nSIM_DEMO_SHOW_CODE=1\n"))
        self.assertEqual(text.count("SIM_DEMO=1"), 1)
        self.assertEqual(text.count("SIM_DEMO_SHOW_CODE=1"), 1)

    def test_without_demo_untouched(self):
        self.assertNotIn("SIM_DEMO", self.run_setup([], []))


if __name__ == "__main__":
    unittest.main()
