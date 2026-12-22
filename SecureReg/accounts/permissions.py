"""
accounts/permissions.py - role-based access control (RBAC).

Every protected page asks for a PERMISSION, never for a role directly; this
table is the single place that says which role holds which permission.
Adding a role (e.g. a read-only "auditor") means adding one line here.

SECURITY
- Least privilege: a normal user can only see and change their OWN account.
- Admins see every account and every security event - but never secrets:
  password hashes, 2FA secrets and backup codes are not shown to anyone.
- Checked on the SERVER for every request (hiding a menu link is not
  access control). Refusals are logged as possible privilege probing.
"""
from functools import wraps

from django.contrib.auth.views import redirect_to_login
from django.core.exceptions import PermissionDenied

ROLE_PERMISSIONS = {
    "user": frozenset({
        "account.view_own",            # own dashboard + own activity
        "account.change_own",          # own password, own 2FA
    }),
    "admin": frozenset({
        "account.view_own",
        "account.change_own",
        "monitor.view",                # security monitor (charts, stats)
        "users.view_all",              # every account, incl. decrypted email
        "users.manage",                # change role, (de)activate, unlock, reset 2FA
        "events.view_all",             # full audit log
        "ips.manage",                  # unblock IPs
        "honeypot.manage",             # honeypot settings + hits
    }),
}


def role_of(user):
    if not user.is_authenticated or not user.is_active:
        return None
    return "admin" if user.is_superuser else user.role


def has_perm(user, perm):
    return perm in ROLE_PERMISSIONS.get(role_of(user), frozenset())


def permission_required(perm):
    """
    View decorator. Anonymous -> login page. Logged in without the
    permission -> 403 (a redirect would hide that access was refused) and a
    warning event, so repeated probing shows up in the monitor.
    """
    def decorator(view):
        @wraps(view)
        def wrapper(request, *args, **kwargs):
            if not request.user.is_authenticated:
                return redirect_to_login(request.get_full_path())
            if not has_perm(request.user, perm):
                from monitoring.audit import log_event
                log_event(request, "unauthorised_dashboard_access", username=request.user.username,
                          severity="warning", permission=perm)
                raise PermissionDenied
            return view(request, *args, **kwargs)
        return wrapper
    return decorator
