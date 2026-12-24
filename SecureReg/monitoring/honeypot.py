"""
monitoring/honeypot.py - decoy admin login pages (fake admin honeypot).

Attack tools scan every site for /admin/, /wp-login.php, /phpmyadmin/ ...
Our real admin is at settings.ADMIN_URL, so NOBODY legitimate has a reason
to use these paths. The decoy looks like an ordinary admin login:
- every visit is logged ("honeypot_trap_visit");
- every login attempt is logged ("honeypot_trap_login", critical) with the
  username tried - NEVER the password - and the IP is blocked at once
  (see monitoring/ids.py rule R6, settings on the admin Honeypot page);
- it always answers "wrong username or password", so the attacker learns
  nothing and wastes time.

SECURITY NOTES
- The decoy form is CSRF-protected like every form. Otherwise a malicious
  site could make a VISITOR's browser POST to the decoy and get that
  innocent visitor's IP blocked (a denial-of-service via the honeypot).
  For the same reason plain visits only block after several hits.
- A signed-in admin who opens a decoy (e.g. to test it) is logged but never
  blocked, so the admin cannot lock themselves out.
"""
import re

from django.conf import settings
from django.shortcuts import render
from django.views.decorators.csrf import csrf_protect

from .audit import log_event
from .models import HoneypotConfig

PATH_RE = re.compile(r"^[A-Za-z0-9._\-/]+$")


def reserved_prefixes():
    """Real parts of the site that may never be turned into a trap."""
    return [settings.ADMIN_URL.strip("/").lower(), "accounts", "monitoring", "captcha", "api", "static"]


def path_problem(path):
    """Return an error message if `path` cannot be a trap, else None."""
    p = path.strip().strip("/").lower()
    if not p:
        return "The home page cannot be a trap."
    if not PATH_RE.match(p):
        return f"'{path}': use only letters, digits and . _ - /"
    for r in reserved_prefixes():
        if p == r or p.startswith(r + "/") or r.startswith(p + "/"):
            return f"'{path}' is part of the real site (/{r}/) and cannot be a trap."
    return None


def match_trap(request, config):
    """The trap that `request` falls into (the path itself or one of its parent folders), or None."""
    if not config.fake_admin_enabled:
        return None
    traps = config.trap_set()
    parts = request.path_info.strip("/").lower().split("/")
    for depth in range(1, len(parts) + 1):        # /wp-admin/x/y -> "wp-admin", "wp-admin/x", ...
        candidate = "/".join(parts[:depth])
        if candidate in traps:
            return candidate
    return None


def _admin_test(request):
    user = getattr(request, "user", None)
    return bool(user and user.is_authenticated and user.is_admin)


@csrf_protect
def _trap_login(request, admin_test):
    error = False
    if request.method == "POST":
        error = True
        log_event(request, "honeypot_trap_login", severity="critical",
                  username=request.POST.get("username", "")[:150], admin_test=admin_test)
    return render(request, "monitoring/trap_login.html", {"error": error})


class HoneypotMiddleware:
    """Serves the decoy page for trap paths (runs after auth, before the URL resolver)."""

    def __init__(self, get_response):
        self.get_response = get_response

    def __call__(self, request):
        config = HoneypotConfig.load()
        trap = match_trap(request, config)
        if trap is None:
            return self.get_response(request)
        admin_test = "yes" if _admin_test(request) else "no"
        log_event(request, "honeypot_trap_visit", severity="warning", trap=trap, method=request.method,
                  admin_test=admin_test)
        return _trap_login(request, admin_test)
