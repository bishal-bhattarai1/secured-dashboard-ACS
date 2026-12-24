"""
accounts/invites.py - sign-up by admin invitation.

FLOW
1. An admin enters the person's email on the admin panel's Invitations page.
2. That address gets an email with a single-use link (accounts.models.Invitation).
3. The link opens the sign-up page: the person picks a username and a
   password. The email address is fixed by the invitation.
4. A 6-digit code is emailed to the same address (accounts/email_otp.py).
5. When the right code is entered the account is created, the invitation is
   used up and the person is signed in.

SECURITY: opening the link moves the token from the URL into the
server-side session and redirects to a URL without it, so the token does not
stay in the address bar, the browser history or Referer headers.
"""
import logging

from django.conf import settings
from django.core.mail import send_mail
from django.template.loader import render_to_string

from .models import Invitation

logger = logging.getLogger(__name__)

SESSION_KEY = "invite_token"


def remember(session, token):
    session[SESSION_KEY] = token


def current(session):
    """The usable invitation this browser opened, or None (and forget a dead one)."""
    invitation = Invitation.from_token(session.get(SESSION_KEY))
    if invitation is None:
        session.pop(SESSION_KEY, None)
    return invitation


def forget(session):
    session.pop(SESSION_KEY, None)


def send_invite_email(email, link, invited_by):
    """Send the invitation. Returns True if the mail server accepted it."""
    context = {"link": link, "hours": settings.INVITE_TTL_HOURS, "invited_by": invited_by}
    try:
        send_mail(
            subject="You're invited to create a SecureReg account",
            message=render_to_string("accounts/email/invite.txt", context),
            html_message=render_to_string("accounts/email/invite.html", context),
            from_email=settings.DEFAULT_FROM_EMAIL,
            recipient_list=[email],
            fail_silently=False,
        )
        return True
    except Exception:   # SMTP down, wrong app password, no internet...
        # Log the error type only - never the link (it is a credential) or the address.
        logger.exception("Could not send invitation email")
        return False
