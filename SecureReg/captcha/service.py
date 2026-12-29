"""
captcha/service.py - create and check CAPTCHA challenges.

    create_challenge(session=...)  -> challenge of a random type (+ .payload for the browser)
    validate(session, key, answer, telemetry) -> (ok, reason)

`session` is the visitor's Django session (server-side, database backed).
"""
import base64
import hashlib
import hmac
import json
import secrets

from django.conf import settings
from django.db import transaction
from django.utils import timezone

from . import generator
from .models import CaptchaChallenge

KINDS = ("text", "math", "grid", "slider")
NO_JS_KINDS = ("text", "math")         # the others need captcha.js
SESSION_IDS = "captcha_ids"           # challenge ids issued to this session
SESSION_FAILURES = "captcha_failures"  # drives adaptive difficulty
SESSION_LAST_KIND = "captcha_last_kind"  # so "New" always gives a different type
MAX_SESSION_IDS = 10                  # several tabs / refreshes; oldest dropped
MAX_ANSWER_LENGTH = 40
MAX_TELEMETRY_LENGTH = 500


def random_kind(session=None, kinds=KINDS):
    """A random type, never the one this session saw last. The visitor cannot choose it."""
    last = session.get(SESSION_LAST_KIND) if session is not None else None
    return secrets.choice([k for k in kinds if k != last])


def normalise_answer(kind, answer):
    """Canonical form, so ' abc12 ' == 'ABC12' and '7,0,3' == '0,3,7'. None if malformed."""
    answer = (answer or "").strip()
    if not answer or len(answer) > MAX_ANSWER_LENGTH:
        return None
    if kind == "grid":
        try:
            cells = sorted({int(p) for p in answer.split(",") if p.strip()})
        except ValueError:
            return None
        return ",".join(map(str, cells)) if cells and all(0 <= c < 9 for c in cells) else None
    if kind in ("math", "slider"):
        try:
            return str(int(float(answer))) if kind == "slider" else str(int(answer))
        except ValueError:
            return None
    return answer.upper()


def _digest(kind, answer):
    """
    SECURITY: store HMAC-SHA256(SECRET_KEY, kind:answer), never the answer.
    Keyed, so the small answer spaces (a sum, a slider position) cannot be
    reversed by hashing every candidate without the server's secret.
    """
    msg = f"{kind}:{answer}".encode()
    return hmac.new(settings.SECRET_KEY.encode(), msg, hashlib.sha256).hexdigest()


def is_hard(session):
    return bool(session) and session.get(SESSION_FAILURES, 0) >= settings.CAPTCHA_HARD_AFTER_FAILURES


def _data_uri(image):
    if not image:
        return None
    mime = "jpeg" if image.startswith(b"\xff\xd8") else "png"
    return f"data:image/{mime};base64," + base64.b64encode(image).decode()


def create_challenge(kind=None, session=None):
    """
    Create a challenge (random type unless `kind` is given), remember its id in `session` and return it with a
    `.payload` dict for the browser (images as base64 data URIs, prompt, alt
    text). The payload never contains the answer.
    """
    kind = kind or random_kind(session)
    hard = is_hard(session)
    # Purge expired challenges so the table cannot be grown without bound.
    CaptchaChallenge.objects.filter(expires_at__lt=timezone.now()).delete()
    answer, raw = generator.generate(kind, hard)
    challenge = CaptchaChallenge.objects.create(kind=kind, hard=hard,
                                                answer_hash=_digest(kind, normalise_answer(kind, answer)))
    if session is not None:
        ids = [k for k in session.get(SESSION_IDS, []) if k != challenge.key]
        session[SESSION_IDS] = (ids + [challenge.key])[-MAX_SESSION_IDS:]
        session[SESSION_LAST_KIND] = kind
    challenge.payload = {
        "key": challenge.key,
        "type": kind,
        "hard": hard,
        "lead": raw.get("lead", ""),
        "prompt": raw.get("prompt", ""),
        "help": raw.get("help", ""),
        "alt": raw.get("alt", ""),
        "image": _data_uri(raw.get("image")),
        "example": _data_uri(raw.get("example")),
        "piece": _data_uri(raw.get("piece")),
        "piece_y": raw.get("piece_y"),
        "piece_size": raw.get("piece_size"),
        "width": raw.get("width"),
        "height": raw.get("height"),
        "expires_in": settings.CAPTCHA_TTL_SECONDS,
    }
    return challenge


def check_drag_telemetry(raw):
    """
    Slider only. Returns None if the drag looks human, else a reason.

    The browser reports {"input", "duration", "moves", "y_var"}. A script that
    jumps, moves in a perfect line or is impossibly fast fails. LIMIT: this
    comes from the client, so a determined bot can fake it; the other checks
    (session, expiry, attempts, rate limit) still apply.
    """
    if not raw or len(raw) > MAX_TELEMETRY_LENGTH:
        return "missing_telemetry"
    try:
        t = json.loads(raw)
        kind = t["input"]
        duration, moves, y_var = float(t["duration"]), int(t["moves"]), float(t.get("y_var", 0))
    except (ValueError, KeyError, TypeError):
        return "bad_telemetry"
    if duration > 120_000:
        return "drag_too_slow"
    if kind == "keyboard":
        if moves < 2 or duration < settings.CAPTCHA_SLIDER_MIN_DRAG_MS:
            return "keyboard_too_fast"
        return None
    if kind != "pointer":
        return "bad_telemetry"
    if duration < settings.CAPTCHA_SLIDER_MIN_DRAG_MS:
        return "drag_too_fast"
    if moves < settings.CAPTCHA_SLIDER_MIN_MOVES:
        return "too_few_moves"
    if y_var <= 0:
        return "perfectly_straight_drag"   # a human hand always wobbles a little
    return None


def _matches(challenge, answer):
    if challenge.kind == "slider":
        # Accept within +/- tolerance: compare against the HMAC of each
        # candidate position (constant-time each), never storing x itself.
        x = int(answer)
        tol = settings.CAPTCHA_SLIDER_TOLERANCE
        return any(hmac.compare_digest(challenge.answer_hash, _digest("slider", str(c)))
                   for c in range(x - tol, x + tol + 1))
    return hmac.compare_digest(challenge.answer_hash, _digest(challenge.kind, answer))


def _record_failure(session):
    if session is not None:
        session[SESSION_FAILURES] = session.get(SESSION_FAILURES, 0) + 1


def can_retry(session, key):
    """After a wrong answer: may this session try the SAME challenge again?"""
    if session is None or key not in session.get(SESSION_IDS, []):
        return False
    challenge = CaptchaChallenge.objects.filter(key=key).first()
    return challenge is not None and challenge.is_live()


def validate(session, key, answer, telemetry=None):
    """
    Check an answer. Returns (ok, reason) - reason is for the audit log only.

    SECURITY:
    - The id must have been issued to THIS session.
    - select_for_update + transaction: two parallel requests cannot both use
      the same challenge (race condition).
    - Wrong answer -> attempts + 1; at CAPTCHA_MAX_ATTEMPTS it is burned.
    - Right answer -> marked used (single-use, no replay).
    - Constant-time comparison of HMAC digests.
    """
    if session is None:
        return False, "no_session"
    if not key or len(key) > 64:
        return False, "missing"
    if key not in session.get(SESSION_IDS, []):
        _record_failure(session)
        return False, "session_mismatch"

    with transaction.atomic():
        challenge = CaptchaChallenge.objects.select_for_update().filter(key=key).first()
        if challenge is None or not challenge.is_live():
            reason = "unknown" if challenge is None else ("used" if challenge.used else
                                                          "expired" if challenge.is_expired() else "too_many_attempts")
            _record_failure(session)
            return False, reason

        normalised = normalise_answer(challenge.kind, answer)
        reason = None
        if normalised is None:
            reason = "malformed"
        elif challenge.kind == "slider":
            reason = check_drag_telemetry(telemetry)
            if reason:
                challenge.used = True   # bot-like: burn it, no second try on this one
        if reason is None and _matches(challenge, normalised):
            challenge.used = True
            challenge.save(update_fields=["used"])
            session[SESSION_IDS] = [k for k in session.get(SESSION_IDS, []) if k != key]
            session[SESSION_FAILURES] = 0
            return True, "ok"

        challenge.attempts += 1
        if challenge.attempts >= settings.CAPTCHA_MAX_ATTEMPTS:
            challenge.used = True
        challenge.save(update_fields=["attempts", "used"])
    _record_failure(session)
    return False, reason or "wrong_answer"
