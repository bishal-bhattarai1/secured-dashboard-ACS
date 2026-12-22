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
"""
from datetime import timedelta

from django.conf import settings
from django.contrib.auth import get_user_model
from django.contrib.auth.backends import ModelBackend
from django.utils import timezone

from monitoring.audit import log_event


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
            return None

        if user.is_locked():
            # Still burn the hashing time so a locked account is not detectable by timing.
            user.check_password(password)
            log_event(request, "login_blocked_locked", username=user.username, severity="warning",
                      locked_until=user.locked_until.isoformat())
            if request is not None:
                request.account_locked = True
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
            seconds = min(settings.LOCKOUT_BASE_SECONDS * (2 ** user.lockout_count), settings.LOCKOUT_MAX_SECONDS)
            user.locked_until = timezone.now() + timedelta(seconds=seconds)
            user.lockout_count += 1
            user.failed_login_count = 0
            fields += ["locked_until", "lockout_count"]
            log_event(request, "account_locked", username=user.username, severity="critical",
                      lock_seconds=seconds, lockout_count=user.lockout_count)
        user.save(update_fields=fields)
        log_event(request, "login_failed", username=user.username, severity="warning", reason="bad_password")
