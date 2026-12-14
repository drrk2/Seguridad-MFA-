"""Builds the self-contained deck: embeds the screenshots as data URIs.

    python presentacion/build.py

Screenshots are taken from presentacion/capturas/<name>.png when present, else docs/evidencias/<name>.png.
Output: presentacion/presentacion.html and the gentle-design artboard (if the design folder exists).
"""
import base64
import os
import re
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
ARTBOARD = r"C:\Users\Cesar\revoe-control\design\sim-2fa-presentacion\01-presentacion.html"


def shot(name):
    for d in (os.path.join(HERE, "capturas"), os.path.join(ROOT, "docs", "evidencias")):
        p = os.path.join(d, name + ".png")
        if os.path.exists(p):
            with open(p, "rb") as f:
                return "data:image/png;base64," + base64.b64encode(f.read()).decode()
    sys.exit(f"missing screenshot: {name}")


def video(name):
    p = os.path.join(HERE, "videos", name + ".mp4")
    if not os.path.exists(p):
        sys.exit(f"missing video: {name} (run presentacion/videos.py)")
    with open(p, "rb") as f:
        return "data:video/mp4;base64," + base64.b64encode(f.read()).decode()


def main():
    with open(os.path.join(HERE, "deck.src.html"), encoding="utf-8") as f:
        html = f.read()
    html = re.sub(r"\{\{shot:([a-z0-9_-]+)\}\}", lambda m: shot(m.group(1)), html)
    html = re.sub(r"\{\{video:([a-z0-9_-]+)\}\}", lambda m: video(m.group(1)), html)
    out = os.path.join(HERE, "presentacion.html")
    with open(out, "w", encoding="utf-8", newline="\n") as f:
        f.write(html)
    targets = [out]
    if os.path.isdir(os.path.dirname(ARTBOARD)):
        with open(ARTBOARD, "w", encoding="utf-8", newline="\n") as f:
            f.write(html)
        targets.append(ARTBOARD)
    print("built:", *targets, f"({len(html) // 1024} KB)")


if __name__ == "__main__":
    main()
