"""
accounts/email_otp.py - 6-digit email code at sign-up.

1. The sign-up form is valid, but NO account is created yet. The details wait
   in the server-side session, encrypted; the password is already a hash.
2. A random 6-digit code is emailed to the given address.
3. The right code creates the account, so the mailbox is proven first.

SECURITY: only a keyed HMAC of the code is stored, compared in constant time.
It expires after 10 minutes and 5 wrong tries cancel the sign-up. New codes
have a cooldown and a maximum, so nobody's mailbox can be flooded.
"""
import hashlib
import hmac
import json
import secrets
import time

from django.conf import settings
from django.contrib.auth.hashers import make_password

from . import crypto
from .mailer import send_template_email

SESSION_KEY = "pending_registration"


# ----------------------------------------------------------------- helpers
def generate_code():
    digits = settings.EMAIL_OTP_LENGTH
    return f"{secrets.randbelow(10 ** digits):0{digits}d}"


def digest(code, nonce):
    key = hmac.new(settings.SECRET_KEY.encode(), b"securereg/email-otp/v1", hashlib.sha256).digest()
    return hmac.new(key, f"{nonce}:{code}".encode(), hashlib.sha256).hexdigest()


def normalise_code(code):
    """Accept '123 456' or '123-456' as well as '123456'."""
    return "".join(ch for ch in str(code or "") if ch.isdigit())


def mask_email(email):
    """'alice.smith@gmail.com' -> 'a*********h@gmail.com', for showing on screen."""
    local, _, domain = email.partition("@")
    if len(local) <= 2:
        masked = local[:1] + "*" * (len(local) - 1)
    else:
        masked = local[0] + "*" * (len(local) - 2) + local[-1]
    return f"{masked}@{domain}"


# ----------------------------------------------------------- session store
def load(session):
    """Return the pending registration dict, or None if missing/expired/tampered."""
    token = session.get(SESSION_KEY)
    if not token:
        return None
    try:
        pending = json.loads(crypto.decrypt(token))
    except Exception:   # InvalidToken or bad JSON: treat as absent
        session.pop(SESSION_KEY, None)
        return None
    if time.time() - pending["created"] > settings.PENDING_REGISTRATION_TTL_SECONDS:
        session.pop(SESSION_KEY, None)
        return None
    return pending


def _store(session, pending):
    session[SESSION_KEY] = crypto.encrypt(json.dumps(pending))


def clear(session):
    session.pop(SESSION_KEY, None)


def _new_code(pending):
    """Make a fresh code (invalidating any previous one); return it in clear for the email."""
    code = generate_code()
    pending["nonce"] = secrets.token_hex(16)
    pending["code_hash"] = digest(code, pending["nonce"])
    pending["sent_at"] = time.time()
    pending["expires"] = time.time() + settings.EMAIL_OTP_TTL_SECONDS
    pending["attempts"] = 0
    pending["send_failed"] = False
    return code


# ------------------------------------------------------------------ public
def start(session, username, email, raw_password, invite_id=None):
    """Begin a pending registration and return the first code to email."""
    pending = {
        "username": username,
        "email": email,
        "invite_id": invite_id,   # None = public sign-up; else re-checked when the code is entered
        # Hashed NOW with the normal peppered Argon2id hasher; the plaintext
        # password is not kept anywhere after this request.
        "password_hash": make_password(raw_password),
        "created": time.time(),
        "resends": 0,
    }
    code = _new_code(pending)
    _store(session, pending)
    return code


def mark_send_failed(session):
    """The email did not go out: say so on the page and allow a resend at once."""
    pending = load(session)
    if pending is not None:
        pending["send_failed"] = True
        pending["sent_at"] = 0
        _store(session, pending)


def resend_wait(pending):
    """Seconds until another code may be sent (0 = now)."""
    return max(0, int(pending["sent_at"] + settings.EMAIL_OTP_RESEND_COOLDOWN_SECONDS - time.time()))


def resend(session):
    """Return (code, None) or (None, reason) where reason is 'cooldown' or 'too_many'."""
    pending = load(session)
    if pending is None:
        return None, "expired"
    if pending["resends"] >= settings.EMAIL_OTP_MAX_RESENDS:
        return None, "too_many"
    if resend_wait(pending) > 0:
        return None, "cooldown"
    pending["resends"] += 1
    code = _new_code(pending)
    _store(session, pending)
    return code, None


def verify(session, code):
    """
    Check a submitted code. Returns (pending, None) on success, or
    (None, reason): 'expired', 'code_expired', 'wrong', 'too_many_attempts'.
    """
    pending = load(session)
    if pending is None:
        return None, "expired"
    if time.time() > pending["expires"]:
        return None, "code_expired"
    ok = hmac.compare_digest(digest(normalise_code(code), pending["nonce"]), pending["code_hash"])
    if ok:
        clear(session)   # single use
        return pending, None
    pending["attempts"] += 1
    if pending["attempts"] >= settings.EMAIL_OTP_MAX_ATTEMPTS:
        clear(session)   # burn the whole pending registration
        return None, "too_many_attempts"
    _store(session, pending)
    return None, "wrong"


def send_code_email(email, username, code):
    """Send the code. Returns True if the mail server accepted it."""
    return send_template_email(email, f"Your SecureReg verification code: {code}", "otp", {
        "username": username, "code": code, "minutes": settings.EMAIL_OTP_TTL_SECONDS // 60})
