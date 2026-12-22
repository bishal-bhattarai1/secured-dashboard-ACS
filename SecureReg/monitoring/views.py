"""
monitoring/views.py - admin panel (security monitor, users, events,
honeypot) and safe error pages. Every admin page requires a permission from
accounts/permissions.py (role-based access control).
"""
from datetime import timedelta
from functools import wraps

from django.contrib import messages
from django.contrib.auth import get_user_model
from django.core.paginator import Paginator
from django.db.models import Count, Q
from django.db.models.functions import TruncHour
from django.http import JsonResponse
from django.shortcuts import get_object_or_404, redirect, render
from django.utils import timezone
from django.views.decorators.http import require_GET, require_http_methods, require_POST

from accounts import crypto
from accounts.permissions import ROLE_PERMISSIONS, permission_required

from .audit import log_event
from .forms import HoneypotConfigForm
from .ids import HONEYPOT_EVENTS
from .labels import details_text, event_label
from .models import BlockedIP, HoneypotConfig, SecurityEvent

User = get_user_model()


def admin_required(view):
    """Kept for older imports: the security monitor needs the "monitor.view" permission."""
    return permission_required("monitor.view")(view)


@admin_required
@require_GET
def dashboard(request):
    now = timezone.now()
    last24 = SecurityEvent.objects.filter(timestamp__gte=now - timedelta(hours=24))
    context = {
        "stats": _stats_24h(now),
        "recent_events": SecurityEvent.objects.all()[:25],
        "last_id": SecurityEvent.objects.order_by("-id").values_list("id", flat=True).first() or 0,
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
        "by_type": {"labels": [event_label(r["event_type"]) for r in by_type], "counts": [r["n"] for r in by_type]},
    })


@permission_required("ips.manage")
@require_POST   # SECURITY: state-changing actions are POST-only and therefore CSRF-protected
def unblock_ip(request, pk):
    blocked = get_object_or_404(BlockedIP, pk=pk)
    log_event(request, "ip_unblocked", username=request.user.username, unblocked_ip=blocked.ip_address)
    blocked.delete()
    messages.success(request, f"{blocked.ip_address} unblocked.")
    # Only fixed page names, never a URL from the form (no open redirect).
    return redirect("monitoring:honeypot" if request.POST.get("next") == "honeypot" else "monitoring:dashboard")


def _stats_24h(now):
    last24 = SecurityEvent.objects.filter(timestamp__gte=now - timedelta(hours=24))
    hp = last24.filter(event_type__in=HONEYPOT_EVENTS)
    return {
        "logins_ok": last24.filter(event_type="login_success").count(),
        "logins_failed": last24.filter(event_type="login_failed").count(),
        "registrations": last24.filter(event_type="registration_success").count(),
        "lockouts": last24.filter(event_type="account_locked").count(),
        "alerts": last24.filter(severity="critical").count(),
        "blocked_ips": BlockedIP.objects.filter(blocked_until__gt=now).count(),
        "hp_hits": hp.count(),
        "hp_logins": hp.filter(event_type="honeypot_trap_login").count(),
        "hp_form": hp.filter(event_type="honeypot_triggered").count(),
        "hp_total": SecurityEvent.objects.filter(event_type__in=HONEYPOT_EVENTS).count(),
    }


def _event_json(e):
    local = timezone.localtime(e.timestamp)
    return {"id": e.id, "time": local.strftime("%H:%M:%S"), "date": local.strftime("%-d %b"),
            "severity": e.severity, "type": e.event_type, "label": event_label(e.event_type),
            "username": e.username, "ip": e.ip_address or "", "path": e.path,
            "details": details_text(e.details), "admin_test": e.details.get("admin_test") == "yes"}


@permission_required("monitor.view")
@require_GET
def live_api(request):
    """
    Polled every few seconds by static/js/live.js. Returns events newer than
    ?after=<id> plus the 24-hour counters. Sent with "X-Live-Poll: 1", which
    the idle-timeout middleware does not count as user activity.
    """
    scope = request.GET.get("scope", "all")
    if scope == "honeypot" and not request.user.can("honeypot.manage"):
        scope = "all"
    try:
        after = max(0, int(request.GET.get("after", "0")))
    except ValueError:
        after = 0
    events = SecurityEvent.objects.filter(id__gt=after)
    if scope == "honeypot":
        events = events.filter(event_type__in=HONEYPOT_EVENTS)
    events = list(events.order_by("-id")[:25])
    now = timezone.now()
    resp = JsonResponse({
        "server_time": timezone.localtime(now).strftime("%H:%M:%S"),
        "last_id": max([after] + [e.id for e in events]),
        "stats": _stats_24h(now),
        "events": [_event_json(e) for e in events],
    })
    resp["Cache-Control"] = "no-store"
    return resp


# ------------------------------------------------------------ admin panel
def _page(request, queryset, per_page):
    page = Paginator(queryset, per_page).get_page(request.GET.get("page"))
    params = request.GET.copy()
    params.pop("page", None)
    return page, params.urlencode()


@permission_required("users.view_all")
@require_GET
def users_list(request):
    """Every account. Admins see the (decrypted) email, but never any secret."""
    q = request.GET.get("q", "").strip()[:254]
    role = request.GET.get("role", "")
    status = request.GET.get("status", "")
    users = User.objects.all().order_by("-date_joined")
    if q:
        cond = Q(username__icontains=q)
        if "@" in q:   # emails are encrypted: exact match through the blind index
            cond |= Q(email_index=crypto.blind_index(q))
        users = users.filter(cond)
    if role in ("user", "admin"):
        users = users.filter(role=role)
    now = timezone.now()
    if status == "active":
        users = users.filter(is_active=True)
    elif status == "inactive":
        users = users.filter(is_active=False)
    elif status == "locked":
        users = users.filter(locked_until__gt=now)
    elif status == "2fa":
        users = users.filter(totp_enabled=True)
    elif status == "no2fa":
        users = users.filter(totp_enabled=False)
    page, qs = _page(request, users, 25)
    totals = User.objects.aggregate(
        total=Count("id"), admins=Count("id", filter=Q(role="admin") | Q(is_superuser=True)),
        inactive=Count("id", filter=Q(is_active=False)), locked=Count("id", filter=Q(locked_until__gt=now)),
        with_2fa=Count("id", filter=Q(totp_enabled=True)))
    return render(request, "monitoring/users.html", {
        "page": page, "qs": qs, "q": q, "role": role, "status": status, "totals": totals, "now": now})


@permission_required("users.view_all")
@require_GET
def user_detail(request, pk):
    target = get_object_or_404(User, pk=pk)
    # SECURITY/GDPR: viewing someone's personal data is itself audited.
    log_event(request, "admin_viewed_user", username=request.user.username, target=target.username)
    events = SecurityEvent.objects.filter(
        Q(username__iexact=target.username) | Q(details__target=target.username))[:50]
    return render(request, "monitoring/user_detail.html", {
        "target": target,
        "events": events,
        "is_self": target.pk == request.user.pk,
        "backup_codes_left": target.backup_codes.filter(used_at__isnull=True).count(),
        "history_count": target.password_history.count(),
        "permissions": sorted(ROLE_PERMISSIONS.get("admin" if target.is_superuser else target.role, ())),
        "now": timezone.now(),
    })


USER_ACTIONS = {
    "make_admin": "Promoted to admin",
    "make_user": "Changed to normal user",
    "deactivate": "Account deactivated (signed out everywhere)",
    "activate": "Account activated",
    "unlock": "Lockout cleared",
    "reset_2fa": "Two-factor authentication removed",
}


def _active_admins():
    return User.objects.filter(is_active=True).filter(Q(role="admin") | Q(is_superuser=True)).count()


@permission_required("users.manage")
@require_POST
def user_action(request, pk):
    target = get_object_or_404(User, pk=pk)
    action = request.POST.get("action", "")
    back = redirect("monitoring:user_detail", pk=target.pk)
    if action not in USER_ACTIONS:
        messages.error(request, "Unknown action.")
        return back
    # SECURITY: an admin cannot change their OWN account here (no accidental
    # self-lockout, and a hijacked admin session cannot quietly cover itself).
    if target.pk == request.user.pk:
        messages.error(request, "You cannot change your own account from the admin panel.")
        return back
    removes_admin = action in ("make_user", "deactivate") and target.is_admin
    if removes_admin and _active_admins() <= 1:
        messages.error(request, "This is the last active admin - promote someone else first.")
        return back
    if action == "make_user" and target.is_superuser:
        messages.error(request, "Superusers are always admins. Change this in the Django admin.")
        return back

    if action == "make_admin":
        target.role = User.Role.ADMIN
    elif action == "make_user":
        target.role = User.Role.USER
        target.is_staff = False
    elif action == "deactivate":
        # Inactive users are rejected by the auth backend on their very next
        # request, so any open session ends immediately.
        target.is_active = False
    elif action == "activate":
        target.is_active = True
    elif action == "unlock":
        target.locked_until = None
        target.failed_login_count = 0
        target.lockout_count = 0
    elif action == "reset_2fa":
        target.totp_enabled = False
        target.totp_secret_encrypted = ""
        target.totp_last_used_step = 0
        target.backup_codes.all().delete()
    target.save()
    log_event(request, "admin_user_action", username=request.user.username, severity="warning",
              target=target.username, action=action)
    messages.success(request, f"{target.username}: {USER_ACTIONS[action]}.")
    return back


@permission_required("events.view_all")
@require_GET
def events_list(request):
    events = SecurityEvent.objects.all()
    etype = request.GET.get("type", "")[:50]
    severity = request.GET.get("severity", "")
    q = request.GET.get("q", "").strip()[:150]
    if etype:
        events = events.filter(event_type=etype)
    if severity in ("info", "warning", "critical"):
        events = events.filter(severity=severity)
    if q:
        cond = Q(username__icontains=q)
        if q[:1].isdigit() or ":" in q:   # looks like an IP address
            cond |= Q(ip_address__startswith=q)
        events = events.filter(cond)
    page, qs = _page(request, events, 50)
    types = SecurityEvent.objects.values_list("event_type", flat=True).distinct().order_by("event_type")
    return render(request, "monitoring/events.html", {
        "page": page, "qs": qs, "types": types, "etype": etype, "severity": severity, "q": q})


@permission_required("honeypot.manage")
@require_http_methods(["GET", "POST"])
def honeypot(request):
    config = HoneypotConfig.load()
    form = HoneypotConfigForm(request.POST or None, instance=config)
    if request.method == "POST":
        if form.is_valid():
            config = form.save(commit=False)
            config.updated_by = request.user.username
            config.save()
            log_event(request, "honeypot_settings_changed", username=request.user.username, severity="warning",
                      changed=",".join(form.changed_data) or "none")
            messages.success(request, "Honeypot settings saved.")
            return redirect("monitoring:honeypot")
    now = timezone.now()
    hits = SecurityEvent.objects.filter(event_type__in=HONEYPOT_EVENTS)
    return render(request, "monitoring/honeypot.html", {
        "form": form,
        "config": config,
        "stats": _stats_24h(now),
        "recent": hits[:25],
        "last_id": SecurityEvent.objects.order_by("-id").values_list("id", flat=True).first() or 0,
        "top_ips": (hits.exclude(ip_address=None).values("ip_address").annotate(n=Count("id")).order_by("-n")[:8]),
        "top_usernames": (hits.filter(event_type="honeypot_trap_login").exclude(username="")
                          .values("username").annotate(n=Count("id")).order_by("-n")[:8]),
        "blocked": BlockedIP.objects.filter(blocked_until__gt=now, reason__istartswith="honeypot")
                   | BlockedIP.objects.filter(blocked_until__gt=now, reason__istartswith="bot detected"),
        "trap_urls": ["/" + p + ("/" if "." not in p.rsplit("/", 1)[-1] else "") for p in config.paths()],
    })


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
