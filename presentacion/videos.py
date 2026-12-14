"""Records the three demo scenarios against a running demo server and encodes one mp4 each.

    SIM_DEMO=1 SIM_DEMO_SHOW_CODE=1 SIM_DB=<temp.db> python -c "from app import create_app; create_app().run(port=5055)"
    python presentacion/videos.py

Each video is a sequence of real screens (HTML returned by the server, rendered by headless Edge) with a URL bar
and a step caption on top; ffmpeg joins them. Output: presentacion/videos/esc1.mp4, esc2.mp4, esc3.mp4.
"""
import os
import re
import subprocess
import sys
import tempfile
import time

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
import shots  # noqa: E402  (Session, BASE, EDGE, PW, totp)

totp = shots.totp
Session, BASE, EDGE, PW = shots.Session, shots.BASE, shots.EDGE, shots.PW
OUT = os.path.join(HERE, "videos")
os.makedirs(OUT, exist_ok=True)
TMP = tempfile.mkdtemp(prefix="vid_")
HOST = "https://localhost"

OVERLAY = """<style>
#ovt{position:fixed;top:0;left:0;right:0;height:40px;background:#EDE6D6;border-bottom:1px solid #D9D0BD;z-index:99999;display:flex;align-items:center;padding:0 16px;gap:8px;font:15px ui-monospace,Consolas,monospace;color:#1E1B16}
#ovt i{width:11px;height:11px;border-radius:50%;background:#cfc7b4}
#ovt span{background:#fffdf8;border:1px solid #D9D0BD;border-radius:999px;padding:4px 16px;margin-left:8px;flex:1;max-width:620px}
#ovb{position:fixed;left:0;right:0;bottom:0;background:#1F5C45;color:#fff;z-index:99999;padding:14px 28px;font:600 24px "Segoe UI",system-ui,sans-serif;display:flex;gap:16px;align-items:center}
#ovb b{background:#fff;color:#1F5C45;border-radius:50%;width:36px;height:36px;display:grid;place-items:center;font-size:19px;flex:none}
</style>
<div id="ovt"><i></i><i></i><i></i><span>__URL__</span></div>
<div id="ovb"><b>__N__</b><span>__CAP__</span></div>
<script>addEventListener('load',function(){__JS__});</script>"""

FILL_LOGIN = ("var u=document.querySelector('[name=username]');if(u)u.value='__USER__';"
              "var p=document.querySelector('[name=password]');if(p)p.value='%s';" % PW)
FILL_OTP = ("var ins=[].slice.call(document.querySelectorAll('.otp-boxes input'));"
            "'__CODE__'.split('').forEach(function(d,i){if(ins[i])ins[i].value=d});")

_n = [0]


def frame(html, url, caption, step, js=""):
    html = re.sub(r"(<head[^>]*>)", r'\1<base href="%s/">' % BASE, html, count=1)
    ov = (OVERLAY.replace("__URL__", url).replace("__CAP__", caption).replace("__N__", str(step))
          .replace("__JS__", js))
    html = html.replace("</body>", ov + "</body>", 1)
    _n[0] += 1
    src = os.path.join(TMP, "f%03d.html" % _n[0])
    png = os.path.join(TMP, "f%03d.png" % _n[0])
    with open(src, "w", encoding="utf-8") as f:
        f.write(html)
    subprocess.run([EDGE, "--headless", "--disable-gpu", "--hide-scrollbars", "--window-size=1280,720",
                    "--virtual-time-budget=4000", "--screenshot=" + png, "file:///" + src.replace("\\", "/")],
                   stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, check=True)
    return png


def encode(name, frames):
    """frames: list of (png, seconds)."""
    lst = os.path.join(TMP, name + ".txt")
    with open(lst, "w") as f:
        for png, sec in frames:
            f.write("file '%s'\nduration %s\n" % (png.replace("\\", "/"), sec))
        f.write("file '%s'\n" % frames[-1][0].replace("\\", "/"))
    dst = os.path.join(OUT, name + ".mp4")
    subprocess.run(["ffmpeg", "-y", "-loglevel", "error", "-f", "concat", "-safe", "0", "-i", lst,
                    "-vf", "fps=24,scale=1280:720,format=yuv420p", "-c:v", "libx264", "-preset", "slow",
                    "-crf", "30", "-movflags", "+faststart", dst], check=True)
    print(name, os.path.getsize(dst) // 1024, "KB", flush=True)


def enroll(user):
    s = Session()
    shots.login(s, user)
    html = s.get("/enroll")
    seed = re.search(r"<code>([A-Z2-7]+)</code>", html).group(1)
    code = totp.code_at(seed, time.time())
    s.post("/enroll", {"code": code}, "/enroll")
    return seed, code


def wait_next_step():
    left = 30 - (time.time() % 30)
    time.sleep(left + 1.5)


def main():
    # silent preparation: enrol the authenticator of three accounts (off camera)
    prep = {u: enroll(u) for u in ("lucia", "diego", "sofia")}
    wait_next_step()

    # ---- scenario 1: successful login ----
    s = Session()
    login_html = s.get("/login")
    f = [frame(login_html, HOST + "/login", "Escribes tu usuario y tu contraseña", 1,
               FILL_LOGIN.replace("__USER__", "lucia"))]
    verify_html = shots.Session.post(s, "/login", {"username": "lucia", "password": PW}, "/login")
    f.append(frame(verify_html, HOST + "/verify", "Contraseña correcta, pero todavía falta el código", 2))
    seed = prep["lucia"][0]
    code = totp.code_at(seed, time.time())
    f.append(frame(verify_html, HOST + "/verify", "Escribes el código de 6 dígitos de tu app", 3,
                   FILL_OTP.replace("__CODE__", code)))
    panel_html = s.post("/verify", {"code": code}, "/verify")
    assert "Hola, lucia" in panel_html, "scenario 1 did not reach the panel"
    f.append(frame(panel_html, HOST + "/panel", "Código correcto: entras al panel", 4))
    encode("esc1", list(zip(f, [3.2, 3.2, 3.2, 4.8])))

    # ---- scenario 2: wrong and reused code ----
    s = Session()
    shots.login(s, "diego")
    verify_html = s.get("/verify")
    f = [frame(verify_html, HOST + "/verify", "Escribes un código incorrecto", 1, FILL_OTP.replace("__CODE__", "000000"))]
    err1 = s.post("/verify", {"code": "000000"}, "/verify")
    assert "ya usado" in err1
    f.append(frame(err1, HOST + "/verify", "El portal lo rechaza y sigues sin entrar", 2))
    verify_html = s.get("/verify")
    old = prep["diego"][1]
    f.append(frame(verify_html, HOST + "/verify", "Pruebas con un código que ya usaste antes", 3, FILL_OTP.replace("__CODE__", old)))
    err2 = s.post("/verify", {"code": old}, "/verify")
    assert "ya usado" in err2
    f.append(frame(err2, HOST + "/verify", "También rechazado: cada código sirve una sola vez", 4))
    encode("esc2", list(zip(f, [3.2, 3.6, 3.2, 4.8])))

    # ---- scenario 3: skipping the second step ----
    s = Session()
    login_html = s.get("/login")
    f = [frame(login_html, HOST + "/login", "Pones solo la contraseña", 1, FILL_LOGIN.replace("__USER__", "sofia"))]
    verify_html = shots.Session.post(s, "/login", {"username": "sofia", "password": PW}, "/login")
    f.append(frame(verify_html, HOST + "/verify", "La contraseña es correcta, pero no escribes el código", 2))
    f.append(frame(verify_html, HOST + "/panel", "En la barra de direcciones escribes /panel", 3))
    back = s.get("/panel")
    assert "segundo paso" in back
    f.append(frame(back, HOST + "/login", "El portal te regresa al inicio de sesión", 4))
    encode("esc3", list(zip(f, [3.2, 3.2, 3.6, 4.8])))
    print("done")


if __name__ == "__main__":
    main()
