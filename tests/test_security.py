import os
import re
import sys
import tempfile
import unittest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
import totp
from app import create_app

PW = "contrasena-segura-1"


class Base(unittest.TestCase):
    def setUp(self):
        fd, self.path = tempfile.mkstemp(suffix=".db")
        os.close(fd)
        self.now = 1_700_000_000.0
        self.app = create_app(self.path, clock=lambda: self.now)
        self.app.testing = True
        self.c = self.app.test_client()

    def tearDown(self):
        os.remove(self.path)

    def csrf(self, url):
        html = self.c.get(url).get_data(as_text=True)
        return re.search(r'name="csrf" value="([0-9a-f]+)"', html).group(1)

    def post(self, url, page=None, **data):
        data["csrf"] = self.csrf(page or url)
        return self.c.post(url, data=data)

    def register(self, user="ana"):
        r = self.post("/register", username=user, password=PW)
        html = self.c.get("/enroll").get_data(as_text=True)
        seed = re.search(r"<code>([A-Z2-7]+)</code>", html).group(1)
        self.post("/enroll", code=totp.code_at(seed, self.now))
        self.c.post("/logout", data={"csrf": self.csrf("/panel")})
        self.now += 30          # next time step so the enrollment code is not reused
        return seed

    def password_step(self, user="ana", password=PW):
        return self.post("/login", username=user, password=password)


class Flow(Base):
    def test_full_login_two_factors(self):
        seed = self.register()
        r = self.password_step()
        self.assertEqual(r.headers["Location"], "/verify")
        self.assertEqual(self.c.get("/panel").status_code, 302)      # still blocked
        r = self.post("/verify", code=totp.code_at(seed, self.now))
        self.assertEqual(r.headers["Location"], "/panel")
        self.assertEqual(self.c.get("/panel").status_code, 200)

    def test_wrong_password_no_session(self):
        self.register()
        r = self.password_step(password="mala-contrasena")
        self.assertEqual(r.status_code, 200)
        self.assertEqual(self.c.get("/panel").status_code, 302)

    def test_unknown_user_same_message(self):
        a = self.password_step(user="nadie").get_data(as_text=True)
        self.register()
        b = self.password_step(password="x" * 12).get_data(as_text=True)
        msg = "Usuario o contrasena incorrectos."
        self.assertIn(msg, a)
        self.assertIn(msg, b)


class Attacks(Base):
    def test_wrong_code(self):
        self.register()
        self.password_step()
        r = self.post("/verify", code="000000")
        self.assertEqual(r.status_code, 200)
        self.assertEqual(self.c.get("/panel").status_code, 302)

    def test_expired_code(self):
        seed = self.register()
        self.password_step()
        old = totp.code_at(seed, self.now)
        self.now += 120                          # 4 steps later: outside the +-1 window
        self.post("/verify", code=old)
        self.assertEqual(self.c.get("/panel").status_code, 302)

    def test_code_reuse_is_rejected(self):
        seed = self.register()
        self.password_step()
        code = totp.code_at(seed, self.now)
        self.post("/verify", code=code)
        self.assertEqual(self.c.get("/panel").status_code, 200)
        self.c.post("/logout", data={"csrf": self.csrf("/panel")})
        self.password_step()
        self.post("/verify", code=code)          # same code, same time step
        self.assertEqual(self.c.get("/panel").status_code, 302)

    def test_direct_url_skipping_step_2(self):
        self.register()
        self.password_step()                     # only factor 1 done
        r = self.c.get("/panel")
        self.assertEqual((r.status_code, r.headers["Location"]), (302, "/login"))

    def test_direct_url_without_login(self):
        self.assertEqual(self.c.get("/panel").status_code, 302)
        self.assertEqual(self.c.get("/verify").status_code, 302)

    def test_forged_cookie_is_rejected(self):
        self.register()
        with self.c.session_transaction() as s:
            s["stage"], s["uid"] = "authenticated", 1
        self.c.set_cookie("session", "forged.value.here")
        self.assertEqual(self.c.get("/panel").status_code, 302)

    def test_pending_session_expires(self):
        seed = self.register()
        self.password_step()
        self.now += 301
        r = self.post("/verify", page="/login", code=totp.code_at(seed, self.now))
        self.assertIn(r.status_code, (302, 400))
        self.assertEqual(self.c.get("/panel").status_code, 302)

    def test_bruteforce_locks_account(self):
        seed = self.register()
        for _ in range(5):
            self.password_step()
            self.post("/verify", code="000000")
        r = self.password_step()
        self.assertIn("bloqueada", r.get_data(as_text=True))
        self.now += 301                           # lock ends
        self.password_step()
        self.post("/verify", code=totp.code_at(seed, self.now))
        self.assertEqual(self.c.get("/panel").status_code, 200)

    def test_missing_csrf_rejected(self):
        self.assertEqual(self.c.post("/login", data={"username": "a", "password": "b"}).status_code, 400)

    def test_audit_trail_records_events(self):
        self.register()
        self.password_step()
        self.post("/verify", code="000000")
        import sqlite3
        con = sqlite3.connect(self.path)
        ev = {r[0] for r in con.execute("select event from audit")}
        con.close()
        self.assertTrue({"register", "2fa_enrolled", "password_ok", "2fa_fail"} <= ev)


class Totp(unittest.TestCase):
    def test_rfc6238_vector(self):
        import base64
        seed = base64.b32encode(b"12345678901234567890").decode()
        # RFC 6238 Appendix B, SHA1, T=59 -> 94287082 (last 6 digits)
        self.assertEqual(totp.code_at(seed, 59), "287082")

    def test_rejects_non_numeric_and_short(self):
        s = totp.new_seed()
        for bad in ("", "12345", "abcdef", "1234567", None):
            self.assertIsNone(totp.verify(s, bad, 1_700_000_000))


if __name__ == "__main__":
    unittest.main(verbosity=2)
