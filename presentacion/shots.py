"""Walks the real demo flows against a running dev server and saves one screenshot per screen.

    SIM_DEMO=1 SIM_DEMO_SHOW_CODE=1 SIM_DB=<temp.db> python -c "from app import create_app; create_app().run(port=5055)"
    python presentacion/shots.py            # server at http://127.0.0.1:5055

Output: presentacion/capturas/<name>.png (the deck build prefers these over docs/evidencias).
Headless Edge renders the saved HTML with <base> pointing at the server, so styles and scripts load.
"""
import http.cookiejar
import os
import re
import subprocess
import sys
import tempfile
import time
import urllib.error
import urllib.parse
import urllib.request

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
sys.path.insert(0, ROOT)
import totp  # noqa: E402

BASE = os.environ.get("SHOTS_BASE", "http://127.0.0.1:5055")
PW = "Demo-Portal-2026"
OUT = os.path.join(HERE, "capturas")
EDGE = r"C:\Program Files (x86)\Microsoft\Edge\Application\msedge.exe"
os.makedirs(OUT, exist_ok=True)
TMP = tempfile.mkdtemp(prefix="shots_")


class Session:
    def __init__(self):
        self.jar = http.cookiejar.CookieJar()
        self.op = urllib.request.build_opener(urllib.request.HTTPCookieProcessor(self.jar))
        self.html, self.url = "", ""

    def _do(self, req):
        try:
            r = self.op.open(req, timeout=20)
        except urllib.error.HTTPError as e:
            r = e
        self.html, self.url = r.read().decode("utf-8", "replace"), r.geturl()
        return self.html

    def get(self, path):
        return self._do(urllib.request.Request(BASE + path))

    def csrf(self, page=None):
        html = self.get(page) if page else self.html
        return re.search(r'name="csrf" value="([0-9a-f]+)"', html).group(1)

    def post(self, path, data, page=None):
        data = dict(data, csrf=self.csrf(page or path))
        return self._do(urllib.request.Request(BASE + path, urllib.parse.urlencode(data).encode()))


def shot(name, html, width=1280, height=800):
    html = re.sub(r"(<head[^>]*>)", r'\1<base href="%s/">' % BASE, html, count=1)
    src = os.path.join(TMP, name + ".html")
    with open(src, "w", encoding="utf-8") as f:
        f.write(html)
    dst = os.path.join(OUT, name + ".png")
    subprocess.run([EDGE, "--headless", "--disable-gpu", "--hide-scrollbars", f"--window-size={width},{height}",
                    "--virtual-time-budget=4000", f"--screenshot={dst}", "file:///" + src.replace("\\", "/")],
                   stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, check=True)
    print("shot", name, os.path.getsize(dst) // 1024, "KB", flush=True)


def login(s, user, password=PW):
    s.get("/login")
    return s.post("/login", {"username": user, "password": password}, "/login")


def enroll(s):
    """Enroll the authenticator for the user in session; returns (code, recovery page html)."""
    html = s.get("/enroll")
    seed = re.search(r"<code>([A-Z2-7]+)</code>", html).group(1)
    code = totp.code_at(seed, time.time())
    return code, s.post("/enroll", {"code": code}, "/enroll")


def first(html, pattern):
    m = re.search(pattern, html)
    if not m:
        raise SystemExit(f"pattern not found: {pattern}")
    return m.group(1)


def main():
    anon = Session()
    shot("login", anon.get("/login"))

    # --- leo: client reader (enrol, acknowledge a deliverable, bounce, reused code) ---
    s = Session()
    login(s, "leo")
    shot("enrolar", s.get("/enroll"))
    code, rec = enroll(s)
    shot("recuperacion", rec)
    shot("panel_cliente", s.get("/panel"))
    listing = s.get("/deliverables")
    shot("entregables_cliente", listing)
    did = first(listing, r'/deliverables/(\d+)')
    s.get(f"/deliverables/{did}")
    s.post(f"/deliverables/{did}/ack", {}, f"/deliverables/{did}")
    shot("acuse", s.get(f"/deliverables/{did}"))
    shot("tickets_cliente", s.get("/tickets"))
    s.post("/logout", {}, "/panel")
    login(s, "leo")
    shot("verificar", s.get("/verify"))
    shot("rebote", s.get("/panel"))                      # redirected back to the login with the notice
    s.get("/verify")
    shot("error", s.post("/verify", {"code": "000000"}, "/verify"))
    s.get("/verify")
    shot("reuso", s.post("/verify", {"code": code}, "/verify"))
    client_deliverable = did

    # --- sofia: five wrong passwords lock the account ---
    s = Session()
    for k in range(5):
        login(s, "sofia", "clave-incorrecta-%d" % k)
    shot("bloqueo", login(s, "sofia"))

    # --- ines: other client, cannot open Clinica San Mateo's deliverable ---
    s = Session()
    login(s, "ines")
    enroll(s)
    shot("404", s.get(f"/deliverables/{client_deliverable}"))

    # --- lucia: consultant ---
    s = Session()
    login(s, "lucia")
    enroll(s)
    shot("panel", s.get("/panel"))
    shot("entregables", s.get("/deliverables"))
    shot("tickets", s.get("/tickets"))
    shot("autorizaciones", s.get("/authorizations"))
    shot("entregable_nuevo", s.get("/deliverables/new"))

    # --- diego: forensic, custody chain ---
    s = Session()
    login(s, "diego")
    enroll(s)
    lst = s.get("/custody")
    shot("custodia_lista", lst)
    eid = first(lst, r'/custody/(\d+)')
    shot("custodia", s.get(f"/custody/{eid}"), height=900)

    # --- ana: client admin, pending authorization to decide ---
    s = Session()
    login(s, "ana")
    enroll(s)
    shot("panel_ana", s.get("/panel"))
    lst = s.get("/authorizations")
    aid = first(lst, r'/authorizations/(\d+)')
    shot("permiso", s.get(f"/authorizations/{aid}"), height=900)

    # --- admin ---
    s = Session()
    login(s, "admin")
    enroll(s)
    shot("usuarios", s.get("/admin/users"), height=900)
    shot("clientes", s.get("/admin/clients"))
    shot("audit", s.get("/admin/audit"), height=900)
    shot("curso", s.get("/training"))
    print("done")


if __name__ == "__main__":
    main()
