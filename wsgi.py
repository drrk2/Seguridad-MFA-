"""Production entry point: `python wsgi.py` (Waitress).

Behind a reverse proxy (SIM_TRUSTED_PROXIES=N) Waitress is told to trust the forwarded headers,
otherwise it discards them and every request would look like it came from the proxy. Only the
proxy can reach this port (docker `expose`, no published port), so trusting it is safe.
"""
import logging
import os

from app import create_app

logging.basicConfig(level=logging.INFO, format="%(asctime)s %(name)s %(message)s")
app = create_app()

if __name__ == "__main__":
    from waitress import serve
    opts = {}
    hops = int(os.environ.get("SIM_TRUSTED_PROXIES", "0"))
    if hops:
        opts = dict(trusted_proxy="*", trusted_proxy_count=hops,
                    trusted_proxy_headers={"x-forwarded-for", "x-forwarded-proto", "x-forwarded-host"},
                    clear_untrusted_proxy_headers=True)
    serve(app, host=os.environ.get("SIM_HOST", "0.0.0.0"), port=int(os.environ.get("PORT", "8000")), **opts)
