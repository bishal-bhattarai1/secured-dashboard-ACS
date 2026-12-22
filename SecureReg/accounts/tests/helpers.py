"""Shared helpers: produce valid anti-bot fields without weakening production code."""
import time
from unittest import mock

from django.core import signing

from captcha import service
from captcha.forms import TIMESTAMP_SALT

KNOWN_ANSWER = "ABC234"
STRONG_PASSWORD = "Tr4vel-Kettle-Orbit-91!"


def bot_fields(kind="image", solve=True):
    """
    Return the hidden form fields a real browser would send: a signed
    timestamp from 10 s ago, an empty honeypot and a CAPTCHA whose answer we
    know (generation is patched in the TEST only - no backdoor in the app).
    """
    with mock.patch("captcha.service.generator.generate", return_value=(KNOWN_ANSWER, b"png")):
        challenge = service.create_challenge(kind)
    return {
        "form_ts": signing.dumps(time.time() - 10, salt=TIMESTAMP_SALT),
        "website": "",
        "captcha_key": challenge.key,
        "captcha_answer": KNOWN_ANSWER.lower() if solve else "WRONG1",
    }
