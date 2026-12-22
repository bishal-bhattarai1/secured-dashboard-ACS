"""
accounts/password_policy.py - password age rules, shared by the expiry
middleware, the change-password form and the template banner.

    PASSWORD_MAX_AGE          after this the user MUST change it (forced change page)
    PASSWORD_EXPIRY_WARNING   banner shown this long before expiry
    PASSWORD_MIN_AGE          cannot change again sooner than this

WHY A MINIMUM AGE: without one, a user forced to change could change five
times in a row and land back on the old password, defeating the history
check (PasswordHistoryValidator). It does NOT apply to a forced change of an
expired password, and it is enforced in the user's change form only - not as
an AUTH_PASSWORD_VALIDATOR - so an admin can still reset a compromised
account's password at once.

NOTE: NIST SP 800-63B advises against routine expiry (users pick weaker,
predictable passwords). It is implemented here because the brief asks for it;
the values live in settings and can be relaxed.
"""
from django.conf import settings
from django.utils import timezone


def _changed_at(user):
    return getattr(user, "password_changed_at", None)


def applies_to(user):
    return bool(user and user.is_authenticated and user.has_usable_password() and _changed_at(user))


def expires_at(user):
    return _changed_at(user) + settings.PASSWORD_MAX_AGE


def is_expired(user, now=None):
    return applies_to(user) and (now or timezone.now()) >= expires_at(user)


def in_warning_period(user, now=None):
    if not applies_to(user):
        return False
    now = now or timezone.now()
    return expires_at(user) - settings.PASSWORD_EXPIRY_WARNING <= now < expires_at(user)


def min_age_remaining(user, now=None):
    """timedelta left before the password may be changed again (zero if allowed now)."""
    if not applies_to(user) or is_expired(user, now):
        return settings.PASSWORD_MIN_AGE * 0
    allowed_at = _changed_at(user) + settings.PASSWORD_MIN_AGE
    return max(allowed_at - (now or timezone.now()), settings.PASSWORD_MIN_AGE * 0)
