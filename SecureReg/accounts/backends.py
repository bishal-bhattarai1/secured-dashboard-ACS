"""
accounts/backends.py - Django's ModelBackend extended with account lockout.

Because lockout lives in the AUTHENTICATION BACKEND (not just in our login
view), it also protects every other login path, including the Django admin.

SECURITY:
- After LOCKOUT_THRESHOLD consecutive failures the account locks.
- Lock time grows exponentially (60 s, 120 s, 240 s ... capped at 1 h).
  Online guessing becomes hopeless, but a legitimate user is never locked
  out permanently, which limits lockout being abused as denial of service.
- While locked, even the CORRECT password is rejected, so an attacker
  cannot keep guessing during the lock and simply wait for a success.
- The built-in ModelBackend already hashes a dummy password when the
  username does not exist, so response time does not reveal which usernames
  are registered (user-enumeration via timing).
- The sign-in page says "locked for N minutes". Usernames that do not exist
  are "locked" after the same number of tries (counted in the cache), so that
  message does not reveal which usernames are registered either.
"""
import hashlib
from datetime import timedelta

from django.conf import settings
from django.contrib.auth import get_user_model
from django.contrib.auth.backends import ModelBackend
from django.core.cache import cache
from django.utils import timezone

from monitoring.audit import log_event


UNKNOWN_USER_MEMORY_SECONDS = 24 * 60 * 60


def _lock_seconds(lockout_count):
    """Length of the next lock: doubles each time, up to the maximum."""
    return min(settings.LOCKOUT_BASE_SECONDS * (2 ** lockout_count), settings.LOCKOUT_MAX_SECONDS)


def _tell_form(request, locked_until):
    """Let the sign-in form say how long the lock lasts (accounts/forms.py)."""
    if request is not None:
        request.locked_until = locked_until


def _fail_unknown_user(request, username):
    """Count and "lock" a username that does not exist exactly like a real account."""
    key = "unknown-user:" + hashlib.sha256(username.lower().encode()).hexdigest()
    state = cache.get(key) or {"failed": 0, "lockouts": 0, "until": None}
    if not (state["until"] and state["until"] > timezone.now()):
        state["failed"] += 1
        if state["failed"] >= settings.LOCKOUT_THRESHOLD:
            state = {"failed": 0, "lockouts": state["lockouts"] + 1,
                     "until": timezone.now() + timedelta(seconds=_lock_seconds(state["lockouts"]))}
        else:
            state["until"] = None
        cache.set(key, state, UNKNOWN_USER_MEMORY_SECONDS)
    if state["until"]:
        _tell_form(request, state["until"])


class LockoutModelBackend(ModelBackend):
    def authenticate(self, request, username=None, password=None, **kwargs):
        User = get_user_model()
        if username is None or password is None:
            return None
        try:
            user = User._default_manager.get_by_natural_key(username)
        except User.DoesNotExist:
            User().set_password(password)   # equalise timing with a real hash check
            log_event(request, "login_failed", username=username, severity="warning", reason="unknown_user")
            _fail_unknown_user(request, username)
            return None

        if user.is_locked():
            # Still burn the hashing time so a locked account is not detectable by timing.
            user.check_password(password)
            log_event(request, "login_blocked_locked", username=user.username, severity="warning",
                      locked_until=user.locked_until.isoformat())
            _tell_form(request, user.locked_until)
            return None

        if user.check_password(password) and self.user_can_authenticate(user):
            # Reset counters on success. Note: Django's check_password() also
            # transparently upgrades the hash if the hasher/cost changed.
            if user.failed_login_count or user.lockout_count or user.locked_until:
                user.failed_login_count = 0
                user.lockout_count = 0
                user.locked_until = None
                user.save(update_fields=["failed_login_count", "lockout_count", "locked_until"])
            return user

        self._register_failure(request, user)
        return None

    @staticmethod
    def _register_failure(request, user):
        user.failed_login_count += 1
        fields = ["failed_login_count"]
        if user.failed_login_count >= settings.LOCKOUT_THRESHOLD:
            seconds = _lock_seconds(user.lockout_count)
            user.locked_until = timezone.now() + timedelta(seconds=seconds)
            user.lockout_count += 1
            user.failed_login_count = 0
            fields += ["locked_until", "lockout_count"]
            _tell_form(request, user.locked_until)
            log_event(request, "account_locked", username=user.username, severity="critical",
                      lock_seconds=seconds, lockout_count=user.lockout_count)
        user.save(update_fields=fields)
        log_event(request, "login_failed", username=user.username, severity="warning", reason="bad_password")
