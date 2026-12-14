"""TOTP (RFC 6238) implemented with the standard library only, so the logic is auditable."""
import base64
import hashlib
import hmac
import os
import struct
from urllib.parse import quote

STEP = 30      # seconds each code lives
DIGITS = 6


def new_seed() -> str:
    """160-bit random shared key, Base32 (the format authenticator apps expect)."""
    return base64.b32encode(os.urandom(20)).decode()


def hotp(seed: str, counter: int) -> str:
    key = base64.b32decode(seed)
    digest = hmac.new(key, struct.pack(">Q", counter), hashlib.sha1).digest()
    offset = digest[-1] & 0x0F
    code = (struct.unpack(">I", digest[offset:offset + 4])[0] & 0x7FFFFFFF) % 10 ** DIGITS
    return str(code).zfill(DIGITS)


def step_of(now: float) -> int:
    return int(now // STEP)


def code_at(seed: str, now: float) -> str:
    return hotp(seed, step_of(now))


def verify(seed: str, code: str, now: float, last_used_step: int = 0, window: int = 1):
    """Return the matched time step, or None.

    Accepts +-`window` steps of clock drift, but never a step <= last_used_step
    (that blocks replay of an already-consumed code).
    """
    if not (isinstance(code, str) and len(code) == DIGITS and code.isdigit()):
        return None
    current = step_of(now)
    for step in range(current - window, current + window + 1):
        if step > last_used_step and hmac.compare_digest(hotp(seed, step), code):
            return step
    return None


def provisioning_uri(seed: str, username: str, issuer: str = "SIM Aliado Seguro") -> str:
    label, iss = quote(f"{issuer}:{username}"), quote(issuer)
    return f"otpauth://totp/{label}?secret={seed}&issuer={iss}&digits={DIGITS}&period={STEP}"
