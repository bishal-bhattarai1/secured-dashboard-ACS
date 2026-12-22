"""
captcha/models.py - server-side CAPTCHA challenges.

SECURITY:
- The ANSWER never goes to the browser: not in the HTML, not in a cookie.
  (Django's cookie-based sessions are signed but readable, so storing the
  answer there would leak it.) Only an HMAC of the answer is stored here.
- The browser gets only a random, unguessable key (128-bit) and the image.
- Challenges are single-use and expire after CAPTCHA_TTL_SECONDS.
"""
import secrets
from datetime import timedelta

from django.conf import settings
from django.db import models
from django.utils import timezone


def new_key():
    return secrets.token_hex(16)


class CaptchaChallenge(models.Model):
    KIND_CHOICES = [("image", "Distorted text"), ("math", "Arithmetic question")]

    key = models.CharField(max_length=32, unique=True, default=new_key)
    kind = models.CharField(max_length=10, choices=KIND_CHOICES)
    answer_hash = models.CharField(max_length=64)
    image = models.BinaryField()
    created_at = models.DateTimeField(default=timezone.now)
    expires_at = models.DateTimeField()

    def save(self, *args, **kwargs):
        if not self.expires_at:
            self.expires_at = timezone.now() + timedelta(seconds=settings.CAPTCHA_TTL_SECONDS)
        super().save(*args, **kwargs)

    def is_expired(self):
        return self.expires_at <= timezone.now()
