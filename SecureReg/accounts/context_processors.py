"""accounts/context_processors.py - password-expiry banner data and the DEMO_MODE flag for every template."""
from django.conf import settings

from . import password_policy


def _human(delta):
    seconds = int(delta.total_seconds())
    for name, size in (("day", 86400), ("hour", 3600), ("minute", 60)):
        if seconds >= size and seconds % size == 0:
            n = seconds // size
            return f"{n} {name}{'' if n == 1 else 's'}"
    return f"{seconds} seconds"


def password_policy_context(request):
    user = getattr(request, "user", None)
    ctx = {"demo_mode": settings.DEMO_MODE, "password_expires_at": None,
           "password_expiry_warning": False, "password_expired": False,
           "password_max_age_display": _human(settings.PASSWORD_MAX_AGE)}
    if user is not None and password_policy.applies_to(user):
        ctx["password_expires_at"] = password_policy.expires_at(user)
        ctx["password_expired"] = password_policy.is_expired(user)
        ctx["password_expiry_warning"] = password_policy.in_warning_period(user)
    return ctx
