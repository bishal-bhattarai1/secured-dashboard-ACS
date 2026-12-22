"""
monitoring/views.py - security dashboard for staff, plus safe error pages.
"""
from datetime import timedelta
from functools import wraps

from django.contrib.auth.views import redirect_to_login
from django.core.exceptions import PermissionDenied
from django.db.models import Count
from django.db.models.functions import TruncHour
from django.http import JsonResponse
from django.shortcuts import get_object_or_404, redirect, render
from django.utils import timezone
from django.views.decorators.http import require_GET, require_POST

from .audit import log_event
from .models import BlockedIP, SecurityEvent


def admin_required(view):
    """
    SECURITY: role-based access control - the dashboard exposes IPs and
    usernames, so only users with role "admin" (or superusers) may see it. Anonymous users are sent to log in; logged-in non-staff get a
    403 (a redirect loop would hide the fact that access was refused), and
    the attempt is logged as possible privilege probing.
    """
    @wraps(view)
    def wrapper(request, *args, **kwargs):
        if not request.user.is_authenticated:
            return redirect_to_login(request.get_full_path())
        if not request.user.is_admin:
            log_event(request, "unauthorised_dashboard_access", username=request.user.username, severity="warning")
            raise PermissionDenied
        return view(request, *args, **kwargs)
    return wrapper


@admin_required
@require_GET
def dashboard(request):
    now = timezone.now()
    last24 = SecurityEvent.objects.filter(timestamp__gte=now - timedelta(hours=24))
    context = {
        "stats": {
            "logins_ok": last24.filter(event_type="login_success").count(),
            "logins_failed": last24.filter(event_type="login_failed").count(),
            "registrations": last24.filter(event_type="registration_success").count(),
            "lockouts": last24.filter(event_type="account_locked").count(),
            "alerts": last24.filter(severity="critical").count(),
            "blocked_ips": BlockedIP.objects.filter(blocked_until__gt=now).count(),
        },
        "recent_events": SecurityEvent.objects.all()[:25],
        "blocked": BlockedIP.objects.filter(blocked_until__gt=now),
        "top_ips": (last24.filter(event_type="login_failed").exclude(ip_address=None)
                    .values("ip_address").annotate(n=Count("id")).order_by("-n")[:5]),
    }
    return render(request, "monitoring/dashboard.html", context)


@admin_required
@require_GET
def stats_api(request):
    """JSON for the Chart.js charts (fetched by static/js/dashboard.js - same origin only, see CSP connect-src)."""
    now = timezone.now()
    since = now - timedelta(hours=24)
    qs = SecurityEvent.objects.filter(timestamp__gte=since)

    hours = [(since + timedelta(hours=i + 1)).replace(minute=0, second=0, microsecond=0) for i in range(24)]
    series = {t: {h: 0 for h in hours} for t in ("login_success", "login_failed", "registration_success")}
    rows = (qs.filter(event_type__in=series.keys()).annotate(hour=TruncHour("timestamp"))
            .values("event_type", "hour").annotate(n=Count("id")))
    for r in rows:
        if r["hour"] in series[r["event_type"]]:
            series[r["event_type"]][r["hour"]] = r["n"]

    by_type = list(qs.values("event_type").annotate(n=Count("id")).order_by("-n")[:8])
    return JsonResponse({
        "labels": [timezone.localtime(h).strftime("%H:%M") for h in hours],
        "login_success": list(series["login_success"].values()),
        "login_failed": list(series["login_failed"].values()),
        "registrations": list(series["registration_success"].values()),
        "by_type": {"labels": [r["event_type"] for r in by_type], "counts": [r["n"] for r in by_type]},
    })


@admin_required
@require_POST   # SECURITY: state-changing actions are POST-only and therefore CSRF-protected
def unblock_ip(request, pk):
    blocked = get_object_or_404(BlockedIP, pk=pk)
    log_event(request, "ip_unblocked", username=request.user.username, unblocked_ip=blocked.ip_address)
    blocked.delete()
    return redirect("monitoring:dashboard")


# ------------------------------------------------------------ error pages
def csrf_failure(request, reason=""):
    """A failed CSRF check may mean a forged cross-site request - log it."""
    log_event(request, "csrf_failure", severity="warning", reason=reason)
    return render(request, "monitoring/error.html",
                  {"code": 403, "message": "Your form expired or the request was invalid. Reload the page and try again."},
                  status=403)


# SECURITY: generic error pages - no stack traces, versions or paths leak to the client.
def error_403(request, exception=None):
    return render(request, "monitoring/error.html", {"code": 403, "message": "Access denied."}, status=403)


def error_404(request, exception=None):
    return render(request, "monitoring/error.html", {"code": 404, "message": "Page not found."}, status=404)


def error_500(request):
    return render(request, "monitoring/error.html", {"code": 500, "message": "Something went wrong."}, status=500)
