"""
captcha/service.py - create and check CAPTCHA challenges.
"""
import hashlib
import hmac

from django.conf import settings
from django.db import transaction
from django.utils import timezone

from . import generator
from .models import CaptchaChallenge

KINDS = ("image", "math")


def _digest(answer):
    """
    SECURITY: store HMAC-SHA256(SECRET_KEY, answer), never the answer itself.
    A database leak then does not reveal the answers to live challenges.
    """
    normalised = answer.strip().upper()
    return hmac.new(settings.SECRET_KEY.encode(), normalised.encode(), hashlib.sha256).hexdigest()


def create_challenge(kind=None):
    kind = kind if kind in KINDS else settings.CAPTCHA_DEFAULT_TYPE
    # Purge expired challenges so the table cannot be grown without bound.
    CaptchaChallenge.objects.filter(expires_at__lt=timezone.now()).delete()
    answer, png = generator.generate(kind)
    return CaptchaChallenge.objects.create(kind=kind, answer_hash=_digest(answer), image=png)


def validate(key, answer):
    """
    Return True if `answer` solves challenge `key`.

    SECURITY:
    - SINGLE USE: the challenge is deleted whatever the outcome, so a solved
      CAPTCHA cannot be replayed and a wrong guess cannot be retried on the
      same image (no brute force against one challenge).
    - select_for_update + transaction: two parallel requests cannot both
      consume the same challenge (race condition).
    - Constant-time comparison of the digests.
    """
    if not key or not answer or len(answer) > 20:
        return False
    with transaction.atomic():
        challenge = CaptchaChallenge.objects.select_for_update().filter(key=key).first()
        if challenge is None:
            return False
        challenge.delete()
    if challenge.is_expired():
        return False
    return hmac.compare_digest(challenge.answer_hash, _digest(answer))
