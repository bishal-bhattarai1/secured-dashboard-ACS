"""
accounts/totp.py - Time-based One-Time Passwords (RFC 6238), written from the
RFC using only the standard library, so every step can be explained.

    HOTP(K, C) = Truncate(HMAC-SHA1(K, C)) mod 10^digits     (RFC 4226)
    TOTP(K, T) = HOTP(K, floor(unix_time / 30))              (RFC 6238)

Compatible with Google Authenticator, Microsoft Authenticator, Authy, etc.

SECURITY:
- 2FA means a stolen or phished password alone is no longer enough.
- The secret is 160 random bits from the OS CSPRNG (RFC 4226 recommendation).
- Codes are compared in constant time (hmac.compare_digest).
- REPLAY PROTECTION: the caller stores the last accepted time-step and
  rejects any code from the same or an earlier step, so a code seen by a
  shoulder-surfer or captured by malware cannot be reused.
- A +/-1 step window tolerates phone clock drift without widening the
  guessing window much (3 valid codes out of 1,000,000).
"""
import base64
import hashlib
import hmac
import secrets
import struct
import time
from urllib.parse import quote, urlencode


def generate_secret(num_bytes=20):
    """160-bit random secret, base32-encoded (the format authenticator apps expect)."""
    return base64.b32encode(secrets.token_bytes(num_bytes)).decode().rstrip("=")


def _decode_secret(secret_b32):
    padding = "=" * (-len(secret_b32) % 8)
    return base64.b32decode(secret_b32.upper() + padding)


def hotp(secret_b32, counter, digits=6):
    """RFC 4226 HOTP."""
    key = _decode_secret(secret_b32)
    msg = struct.pack(">Q", counter)                    # 8-byte big-endian counter
    digest = hmac.new(key, msg, hashlib.sha1).digest()  # 20-byte HMAC-SHA1
    offset = digest[-1] & 0x0F                          # dynamic truncation (RFC 4226 5.3)
    code = struct.unpack(">I", digest[offset:offset + 4])[0] & 0x7FFFFFFF
    return str(code % (10 ** digits)).zfill(digits)


def current_step(period=30, now=None):
    return int((now if now is not None else time.time()) // period)


def totp(secret_b32, now=None, period=30, digits=6):
    return hotp(secret_b32, current_step(period, now), digits)


def verify(secret_b32, code, last_used_step=0, window=1, period=30, digits=6, now=None):
    """
    Check a code. Returns the matched time-step (int) on success, else None.
    The caller must persist the returned step as the new last_used_step.
    """
    code = (code or "").strip().replace(" ", "")
    if not code.isdigit() or len(code) != digits:
        return None
    step_now = current_step(period, now)
    for step in range(step_now - window, step_now + window + 1):
        if step <= last_used_step:
            continue   # replay protection
        if hmac.compare_digest(hotp(secret_b32, step, digits), code):
            return step
    return None


def provisioning_uri(secret_b32, account_name, issuer, digits=6, period=30):
    """otpauth:// URI encoded into the QR code scanned by authenticator apps."""
    label = quote(f"{issuer}:{account_name}")
    params = urlencode({"secret": secret_b32, "issuer": issuer, "algorithm": "SHA1",
                        "digits": digits, "period": period})
    return f"otpauth://totp/{label}?{params}"


def generate_backup_codes(count=8):
    """Recovery codes like 'k3f9-x2m7' (40 bits each), shown ONCE then stored hashed."""
    alphabet = "abcdefghjkmnpqrstuvwxyz23456789"   # no 0/o/1/l/i look-alikes
    codes = []
    for _ in range(count):
        raw = "".join(secrets.choice(alphabet) for _ in range(8))
        codes.append(f"{raw[:4]}-{raw[4:]}")
    return codes
