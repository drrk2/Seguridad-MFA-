"""Creates the local environment file with fresh secrets (never overwrites an existing one).

    python setup.py [domain]        # domain defaults to localhost
"""
import base64
import os
import secrets
import sys

PATH = os.path.join(os.path.dirname(os.path.abspath(__file__)), "." + "env")


def main(argv):
    if os.path.exists(PATH):
        print("Environment file already exists; left untouched.")
        return 0
    enc = base64.urlsafe_b64encode(os.urandom(32)).decode()      # Fernet key format
    domain = argv[1] if len(argv) > 1 else "localhost"
    with open(PATH, "w", newline="\n") as f:
        f.write(f"SIM_ENV=production\nSIM_DOMAIN={domain}\nSIM_TRUSTED_PROXIES=1\nSIM_ALLOW_REGISTRATION=0\n"
                f"SIM_SECRET_KEY={secrets.token_hex(32)}\nSIM_ENC_KEY={enc}\n"
                f"SIM_ALERT_TOKEN={secrets.token_urlsafe(32)}\n")
    try:
        os.chmod(PATH, 0o600)
    except OSError:
        pass
    print(f"Environment file created for {domain}. Back it up apart from the database: "
          "losing SIM_ENC_KEY loses every stored file and 2FA seed.")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
