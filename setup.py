"""Creates the local environment file with fresh secrets (never overwrites an existing one).

    python setup.py [domain] [--demo]   # domain defaults to localhost

--demo adds SIM_DEMO=1 and SIM_DEMO_SHOW_CODE=1 (sample data and the 2FA code shown on screen)
to the environment file, creating it if needed. Existing values are never overwritten.
Do not use --demo on a real deployment.
"""
import base64
import os
import secrets
import sys

PATH = os.path.join(os.path.dirname(os.path.abspath(__file__)), "." + "env")


def add_demo():
    """Append the demo switches that are missing; never touches or prints other values."""
    with open(PATH, encoding="utf-8") as f:
        have = {line.split("=", 1)[0].strip() for line in f}
    missing = [k for k in ("SIM_DEMO", "SIM_DEMO_SHOW_CODE") if k not in have]
    if missing:
        with open(PATH, "a", newline="\n", encoding="utf-8") as f:
            f.write("".join(f"{k}=1\n" for k in missing))
    return missing


def main(argv):
    demo = "--demo" in argv
    argv = [a for a in argv if a != "--demo"]
    if os.path.exists(PATH):
        if demo:
            print("Demo mode set in the environment file: " + (", ".join(add_demo()) or "already set") + ".")
        else:
            print("Environment file already exists; left untouched.")
        return 0
    enc = base64.urlsafe_b64encode(os.urandom(32)).decode()      # Fernet key format
    domain = argv[1] if len(argv) > 1 else "localhost"
    with open(PATH, "w", newline="\n") as f:
        f.write(f"SIM_ENV=production\nSIM_DOMAIN={domain}\nSIM_TRUSTED_PROXIES=1\nSIM_ALLOW_REGISTRATION=0\n"
                f"SIM_SECRET_KEY={secrets.token_hex(32)}\nSIM_ENC_KEY={enc}\n"
                f"SIM_ALERT_TOKEN={secrets.token_urlsafe(32)}\n"
                + ("SIM_DEMO=1\nSIM_DEMO_SHOW_CODE=1\n" if demo else ""))
    try:
        os.chmod(PATH, 0o600)
    except OSError:
        pass
    print(f"Environment file created for {domain}. Back it up apart from the database: "
          "losing SIM_ENC_KEY loses every stored file and 2FA seed.")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
