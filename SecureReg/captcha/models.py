"""
captcha/models.py - server-side CAPTCHA challenges.

SECURITY:
- The ANSWER never goes to the browser: not in the HTML, not in a cookie.
  Only an HMAC of the answer is stored here, so even a database leak does not
  reveal the answers to live challenges.
- The browser gets only a random, unguessable 128-bit id and the images.
- The id is also remembered in the server-side session and must match, so a
  challenge solved in one browser cannot be used from another (CAPTCHA
  farming / relaying).
- Expires after CAPTCHA_TTL_SECONDS (2 min), at most CAPTCHA_MAX_ATTEMPTS (3)
  wrong answers, and SINGLE-USE: once solved it is marked used.
"""
import secrets
from datetime import timedelta

from django.conf import settings
from django.db import models
from django.utils import timezone


def new_key():
    return secrets.token_urlsafe(16)   # 16 random bytes = 128 bits, 22 URL-safe characters


class CaptchaChallenge(models.Model):
    KIND_CHOICES = [("text", "Distorted text"), ("math", "Arithmetic question"),
                    ("grid", "Image grid"), ("slider", "Slider puzzle")]

    key = models.CharField(max_length=32, unique=True, default=new_key)
    kind = models.CharField(max_length=10, choices=KIND_CHOICES)
    answer_hash = models.CharField(max_length=64)          # HMAC-SHA256, never the answer
    hard = models.BooleanField(default=False)               # adaptive difficulty was applied
    created_at = models.DateTimeField(default=timezone.now)
    expires_at = models.DateTimeField()
    attempts = models.PositiveSmallIntegerField(default=0)
    used = models.BooleanField(default=False)

    def save(self, *args, **kwargs):
        if not self.expires_at:
            self.expires_at = timezone.now() + timedelta(seconds=settings.CAPTCHA_TTL_SECONDS)
        super().save(*args, **kwargs)

    def is_expired(self):
        return self.expires_at <= timezone.now()

    def is_live(self):
        return not self.used and not self.is_expired() and self.attempts < settings.CAPTCHA_MAX_ATTEMPTS
