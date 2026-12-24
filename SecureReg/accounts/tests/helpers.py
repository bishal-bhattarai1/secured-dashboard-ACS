"""Shared helpers: produce valid anti-bot fields without weakening production code."""
import json
import re
import time
from unittest import mock

from django.conf import settings
from django.core import signing
from django.urls import reverse

from captcha import service
from captcha.forms import TIMESTAMP_SALT

KNOWN_ANSWER = "ABC23"
STRONG_PASSWORD = "Tr4vel-Kettle-Orbit-91!"
FAKE_PAYLOAD = {"prompt": "test", "alt": "test", "image": b"png", "piece": None}
HUMAN_DRAG = json.dumps({"input": "pointer", "duration": 900, "moves": 24, "y_var": 1.7})


def issue_challenge(client, kind="text", answer=KNOWN_ANSWER):
    """
    Create a challenge whose answer we know and bind it to `client`'s session,
    exactly as rendering the form would. Generation is patched in the TEST
    only - there is no backdoor in the app.
    """
    session = client.session
    with mock.patch("captcha.service.generator.generate", return_value=(answer, FAKE_PAYLOAD)):
        challenge = service.create_challenge(kind, session=session)
    session.save()
    # After a logout the test client still holds the emptied cookie; point it
    # at the session we just saved (a browser gets this from the page it loads).
    client.cookies[settings.SESSION_COOKIE_NAME] = session.session_key
    return challenge


def bot_fields(client, kind="text", solve=True, answer=KNOWN_ANSWER):
    """
    Return the form fields a real browser would send: a signed timestamp from
    10 s ago, an empty honeypot and a CAPTCHA (bound to the client's session)
    whose answer we know.
    """
    challenge = issue_challenge(client, kind, answer)
    fields = {
        "form_ts": signing.dumps(time.time() - 10, salt=TIMESTAMP_SALT),
        "website": "",
        "captcha_key": challenge.key,
        "captcha_type": kind,
        "captcha_answer": (answer.lower() if solve else "WRONG1"),
    }
    if kind == "slider":
        fields["captcha_telemetry"] = HUMAN_DRAG
    return fields


def emailed_code(index=-1):
    """The 6-digit code from the newest (or `index`-th) email in Django's test outbox."""
    from django.core import mail
    return re.search(r"\b(\d{6})\b", mail.outbox[index].body).group(1)


def open_invite(client, email="alice@example.com", hours=48):
    """Invite `email` (as an admin would) and open the link in `client`. Returns (invitation, token)."""
    from accounts.models import Invitation
    invitation, token = Invitation.create_for(email, None, hours)
    client.get(reverse("accounts:invite_link", args=[token]))
    return invitation, token
