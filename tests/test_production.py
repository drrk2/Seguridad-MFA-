import os
import re
import sqlite3
import unittest

import app as appmod
import totp
from app import create_app
from test_security import PW, Base


class Production(Base):
    def spend_codes(self, n=2):
        """Replace the recovery codes with known ones (the real ones are shown once)."""
        codes = [appmod.new_recovery_code() for _ in range(n)]
        con = sqlite3.connect(self.path)
        con.execute("DELETE FROM recovery")
        con.executemany("INSERT INTO recovery(user_id,code_hash) VALUES(1,?)",
                        [(appmod.recovery_hash(c),) for c in codes])
        con.commit()
        con.close()
        return codes

    def test_seed_encrypted_at_rest(self):
        seed = self.register()
        con = sqlite3.connect(self.path)
        stored = con.execute("select totp_seed from users").fetchone()[0]
        con.close()
        self.assertNotIn(seed, stored)

    def test_enroll_shows_ten_recovery_codes(self):
        self.post("/register", username="ana", password=PW)
        html = self.c.get("/enroll").get_data(as_text=True)
        seed = re.search(r"<code>([A-Z2-7]+)</code>", html).group(1)
        r = self.post("/enroll", code=totp.code_at(seed, self.now))
        found = re.findall(r"<code>[0-9A-F]{5}-[0-9A-F]{5}</code>", r.get_data(as_text=True))
        self.assertEqual(len(found), 10)

    def test_recovery_code_is_single_use(self):
        self.register()
        codes = self.spend_codes()
        self.password_step()
        self.assertEqual(self.c.get("/panel").status_code, 302)
        self.post("/recover", code=codes[0])
        self.assertEqual(self.c.get("/panel").status_code, 200)
        self.c.post("/logout", data={"csrf": self.csrf("/panel")})
        self.password_step()
        self.post("/recover", code=codes[0])                  # reuse rejected
        self.assertEqual(self.c.get("/panel").status_code, 302)
        self.post("/recover", code="AAAAA-AAAAA")             # unknown rejected
        self.assertEqual(self.c.get("/panel").status_code, 302)

    def test_idle_session_expires(self):
        seed = self.register()
        self.password_step()
        self.post("/verify", code=totp.code_at(seed, self.now))
        self.assertEqual(self.c.get("/panel").status_code, 200)
        self.now += 1801
        self.assertEqual(self.c.get("/panel").status_code, 302)

    def test_ip_throttle(self):
        self.register()
        for _ in range(20):
            self.password_step(user=f"nadie{_}")
        self.assertEqual(self.password_step().status_code, 429)
        self.now += 301
        self.assertEqual(self.password_step().status_code, 302)

    def test_healthz(self):
        self.assertEqual(self.c.get("/healthz").get_json(), {"status": "ok"})

    def test_production_config(self):
        os.environ.update(SIM_ENV="production", SIM_SECRET_KEY="k" * 32,
                          SIM_ENC_KEY="x" * 43 + "=")
        try:
            app = create_app(self.path)
            client = app.test_client()
            self.assertEqual(client.get("/register").status_code, 404)
            self.assertTrue(app.config["SESSION_COOKIE_SECURE"])
            self.assertIn("Strict-Transport-Security", client.get("/healthz").headers)
        finally:
            for k in ("SIM_ENV", "SIM_SECRET_KEY", "SIM_ENC_KEY"):
                os.environ.pop(k, None)

    def test_production_requires_secrets(self):
        os.environ["SIM_ENV"] = "production"
        try:
            with self.assertRaises(RuntimeError):
                create_app(self.path)
        finally:
            del os.environ["SIM_ENV"]


if __name__ == "__main__":
    unittest.main()
