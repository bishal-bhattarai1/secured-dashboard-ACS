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
from django.conf import settings

from .mailer import send_template_email
from .models import Invitation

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
    return send_template_email(email, "You're invited to create a SecureReg account", "invite", {
        "link": link, "hours": settings.INVITE_TTL_HOURS, "invited_by": invited_by})
