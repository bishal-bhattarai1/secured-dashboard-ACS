"""
accounts/email_otp.py - email verification with a one-time code (OTP) at sign-up.

FLOW (see accounts/invites.py for the invitation step before this)
1. The sign-up form is validated as usual (CAPTCHA, password policy...).
2. NO account is created yet. The validated details are kept in the
   server-side session as a "pending registration", ENCRYPTED with Fernet:
   username, email and the Argon2id HASH of the password (never the password
   itself).
3. A random 6-digit code is emailed to the address the user typed.
4. The account is created only when the right code is entered. Until then
   nobody can sign in, and an address that does not belong to the user can
   never end up attached to an account.

SECURITY
- The code comes from `secrets` (a CSPRNG), not `random`.
- Only an HMAC of the code is stored, keyed with SECRET_KEY plus a random
  per-code nonce, and compared in constant time (hmac.compare_digest).
- It expires after EMAIL_OTP_TTL_SECONDS (10 min) and allows only
  EMAIL_OTP_MAX_ATTEMPTS (5) wrong guesses. 5 guesses out of 1,000,000 codes
  is a 0.0005 % chance, after which the whole pending registration is thrown
  away and the user must start again (with a new CAPTCHA).
- A resend makes a NEW code (the old one stops working), and resends are
  limited by a cooldown and a maximum count, so the form cannot be used to
  flood someone's mailbox.
- The pending registration is tied to this browser's session and expires
  after PENDING_REGISTRATION_TTL_SECONDS.
"""
import hashlib
import hmac
import json
import logging
import secrets
import time

from django.conf import settings
from django.contrib.auth.hashers import make_password
from django.core.mail import send_mail
from django.template.loader import render_to_string

from . import crypto

logger = logging.getLogger(__name__)

SESSION_KEY = "pending_registration"


# ----------------------------------------------------------------- helpers
def _generate_code():
    digits = settings.EMAIL_OTP_LENGTH
    return f"{secrets.randbelow(10 ** digits):0{digits}d}"


def _digest(code, nonce):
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
    code = _generate_code()
    pending["nonce"] = secrets.token_hex(16)
    pending["code_hash"] = _digest(code, pending["nonce"])
    pending["sent_at"] = time.time()
    pending["expires"] = time.time() + settings.EMAIL_OTP_TTL_SECONDS
    pending["attempts"] = 0
    pending["send_failed"] = False
    return code


# ------------------------------------------------------------------ public
def start(session, username, email, raw_password, invite_id):
    """Begin a pending registration and return the first code to email."""
    pending = {
        "username": username,
        "email": email,
        "invite_id": invite_id,   # re-checked when the code is entered (it may be revoked meanwhile)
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
    ok = hmac.compare_digest(_digest(normalise_code(code), pending["nonce"]), pending["code_hash"])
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
    minutes = settings.EMAIL_OTP_TTL_SECONDS // 60
    context = {"username": username, "code": code, "minutes": minutes}
    try:
        send_mail(
            subject=f"Your SecureReg verification code: {code}",
            message=render_to_string("accounts/email/otp.txt", context),
            html_message=render_to_string("accounts/email/otp.html", context),
            from_email=settings.DEFAULT_FROM_EMAIL,
            recipient_list=[email],
            fail_silently=False,
        )
        return True
    except Exception:   # SMTP down, wrong app password, no internet...
        # Log the error type only - never the code or the address.
        logger.exception("Could not send verification email")
        return False
