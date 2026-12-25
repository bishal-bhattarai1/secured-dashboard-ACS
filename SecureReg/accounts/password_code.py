"""
accounts/password_code.py - emailed code in place of a FORGOTTEN current
password on the change-password page.

SECURITY
- A stolen session alone is not enough: the code goes to the registered
  mailbox, never to an address typed into the form.
- Only a keyed HMAC of the code is stored, tied to this user and session.
- 10-minute expiry, 5 wrong tries, one password change per code, and at most
  3 emails an hour per account (signing in again does not reset the limit).
"""
import hmac
import math
import secrets
import time

from django.conf import settings

from .email_otp import digest, generate_code, normalise_code
from .mailer import send_template_email
from .ratelimit import count_hit

SESSION_KEY = "password_code"


def _nonce(user, nonce):
    # Separates these codes from the sign-up codes, and one account's from another's.
    return f"password-change:{user.pk}:{nonce}"


def load(session, user):
    """The live code record for this user, or None (and forget a dead one)."""
    record = session.get(SESSION_KEY)
    if record and record["uid"] == user.pk and time.time() <= record["expires"]:
        return record
    clear(session)
    return None


def clear(session):
    session.pop(SESSION_KEY, None)


def minutes_left(session, user):
    """Whole minutes (rounded up) until the live code expires; 0 if there is none."""
    record = load(session, user)
    return 0 if record is None else max(1, math.ceil((record["expires"] - time.time()) / 60))


def resend_wait(session, user):
    """Seconds until another code may be requested (0 = now)."""
    record = load(session, user)
    if record is None:
        return 0
    return max(0, int(record["sent_at"] + settings.EMAIL_OTP_RESEND_COOLDOWN_SECONDS - time.time()))


def may_send(user):
    """Count one email against the account's limit. False when the limit is used up."""
    sent = count_hit(f"pwcode-sends:{user.pk}", settings.PASSWORD_CODE_WINDOW_SECONDS)
    return sent <= settings.PASSWORD_CODE_MAX_SENDS


def start(session, user):
    """Make a new code (any previous one stops working); return it in clear for the email."""
    code, nonce, now = generate_code(), secrets.token_hex(16), time.time()
    session[SESSION_KEY] = {
        "uid": user.pk, "nonce": nonce, "code_hash": digest(code, _nonce(user, nonce)),
        "sent_at": now, "expires": now + settings.EMAIL_OTP_TTL_SECONDS, "attempts": 0,
    }
    return code


def looks_like_code(value):
    """Only digits (spaces and dashes allowed) of the right length. No valid password looks like this."""
    compact = str(value).replace(" ", "").replace("-", "")
    return compact.isascii() and compact.isdigit() and len(compact) == settings.EMAIL_OTP_LENGTH


def check(session, user, code):
    """
    True if the code is right. It is NOT used up here, so a rejected new
    password does not cost the user the code; the view calls clear() once the
    password has been changed. Wrong guesses are counted and burn the code.
    """
    record = load(session, user)
    if record is None:
        return False
    if hmac.compare_digest(digest(normalise_code(code), _nonce(user, record["nonce"])), record["code_hash"]):
        return True
    record["attempts"] += 1
    if record["attempts"] >= settings.EMAIL_OTP_MAX_ATTEMPTS:
        clear(session)
    else:
        session[SESSION_KEY] = record
    return False


def send_email(user, code):
    """Send the code to the registered address. Returns True if the mail server accepted it."""
    # No code in the subject: subjects show on lock screens.
    return send_template_email(user.email, "Your SecureReg password change code", "password_code", {
        "username": user.username, "code": code, "minutes": settings.EMAIL_OTP_TTL_SECONDS // 60})
