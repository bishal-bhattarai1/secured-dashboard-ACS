"""
accounts/invites.py - sign-up by admin invitation.

FLOW
1. Invitation.create_for() makes a single-use link for ONE email address. (The admin page
   that sent these links was removed; public sign-up is the normal way in.)
2. The link opens the sign-up page: the person picks a username and a
   password. The email address is fixed by the invitation.
3. A 6-digit code is emailed to the same address (accounts/email_otp.py).
4. When the right code is entered the account is created, the invitation is
   used up and the person is signed in.

SECURITY: opening the link moves the token from the URL into the
server-side session and redirects to a URL without it, so the token does not
stay in the address bar, the browser history or Referer headers.
"""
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
