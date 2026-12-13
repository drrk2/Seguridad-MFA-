"""Production entry point: `python wsgi.py` (Waitress) or `waitress-serve wsgi:app`."""
import logging
import os

from app import create_app

logging.basicConfig(level=logging.INFO, format="%(asctime)s %(name)s %(message)s")
app = create_app()

if __name__ == "__main__":
    from waitress import serve
    serve(app, host=os.environ.get("SIM_HOST", "0.0.0.0"), port=int(os.environ.get("PORT", "8000")))
