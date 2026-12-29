"""
monitoring/views.py - admin panel (security monitor, users, events,
honeypot) and safe error pages. Every admin page requires a permission from
accounts/permissions.py (role-based access control).
"""
import ipaddress
from datetime import timedelta

from django.conf import settings
from django.contrib import messages
from django.contrib.auth import get_user_model
from django.core.cache import cache
from django.core.paginator import Paginator
from django.db.models import Case, Count, Q, Value, When
from django.db.models.functions import TruncHour
from django.http import JsonResponse
from django.shortcuts import get_object_or_404, redirect, render
from django.urls import reverse
from django.utils import timezone
from django.views.decorators.http import require_GET, require_http_methods, require_POST

from accounts import crypto, invites
from accounts.models import Invitation
from accounts.permissions import ROLE_PERMISSIONS, permission_required
from accounts.ratelimit import rate_limit

from .audit import log_event
from .forms import HoneypotConfigForm, InviteForm
from .ids import HONEYPOT_EVENTS, block_ip
from .labels import details_text, event_label
from .models import BlockedIP, HoneypotConfig, SecurityEvent
from .utils import get_client_ip

User = get_user_model()


def _add_wrong_passwords(users):
    """The users as a list, each with .wrong_24h (wrong passwords in the last 24 hours)."""
    users = list(users)
    wrong = SecurityEvent.objects.wrong_passwords_24h([u.username for u in users])
    for u in users:
        u.wrong_24h = wrong.get(u.username.lower(), 0)
    return users


def _last_event_id():
    """Newest event on the page, so the live feed asks only for later ones."""
    return SecurityEvent.objects.order_by("-id").values_list("id", flat=True).first() or 0


@permission_required("monitor.view")
@require_GET
def dashboard(request):
    now = timezone.now()
    last24 = SecurityEvent.objects.filter(timestamp__gte=now - timedelta(hours=24))
    context = {
        "stats": _stats_24h(now),
        "recent_events": SecurityEvent.objects.all()[:25],
        "last_id": _last_event_id(),
        "blocked": BlockedIP.objects.filter(blocked_until__gt=now),
        "locked_users": _add_wrong_passwords(User.objects.filter(locked_until__gt=now).order_by("-locked_until")[:20]),
        "top_ips": (last24.filter(event_type="login_failed").exclude(ip_address=None)
                    .values("ip_address").annotate(n=Count("id")).order_by("-n")[:5]),
    }
    return render(request, "monitoring/dashboard.html", context)


@permission_required("monitor.view")
@require_GET
def stats_api(request):
    """JSON for the Chart.js charts (fetched by static/js/dashboard.js - same origin only, see CSP connect-src)."""
    now = timezone.now()
    since = now - timedelta(hours=24)
    qs = SecurityEvent.objects.filter(timestamp__gte=since)

    local = timezone.localtime(since)   # whole hours in local time, like TruncHour (Nepal is UTC+5:45)
    hours = [(local + timedelta(hours=i + 1)).replace(minute=0, second=0, microsecond=0) for i in range(24)]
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


def _refuse(request, message, back):
    """Show an error message and go back; nothing is changed."""
    messages.error(request, message)
    return back


# Lengths an admin can pick when blocking an IP by hand (hours -> label).
MANUAL_BLOCK_HOURS = {1: "1 hour", 24: "24 hours", 168: "7 days", 720: "30 days"}


@permission_required("ips.manage")
@require_POST   # SECURITY: POST-only, so CSRF-protected
def block_ip_manual(request):
    """Block an IP from the Honeypot page: every request from it gets 403 until the block ends."""
    back = redirect("monitoring:honeypot")
    try:
        ip = str(ipaddress.ip_address(request.POST.get("ip", "").strip()))
    except ValueError:
        return _refuse(request, "That is not a valid IP address.", back)
    try:
        hours = int(request.POST.get("hours", "24"))
    except ValueError:
        hours = 0
    if hours not in MANUAL_BLOCK_HOURS:
        return _refuse(request, "Choose a block length from the list.", back)
    # SECURITY: blocking your own address would lock every admin on it out of the panel.
    if ip == get_client_ip(request):
        return _refuse(request, f"{ip} is the address you are using now. Blocking it would lock you out.", back)
    block_ip(ip, f"Honeypot: blocked by admin {request.user.username}", seconds=hours * 3600)
    log_event(request, "ip_blocked_by_admin", username=request.user.username, severity="warning",
              blocked_ip=ip, hours=hours)
    messages.success(request, f"{ip} blocked for {MANUAL_BLOCK_HOURS[hours]}. It can no longer open any page.")
    return back


def _stats_24h(now):
    """Counters for the monitor and honeypot pages. Polled every few seconds by the live feed,
    so the 24-hour counts come from ONE aggregate query, limited by a WHERE on the timestamp
    index to the last day's rows (without it every poll scanned the whole log). The all-time
    honeypot total is a separate count answered from the event_type index."""
    stats = SecurityEvent.objects.filter(timestamp__gte=now - timedelta(hours=24)).aggregate(
        logins_ok=Count("id", filter=Q(event_type="login_success")),
        logins_failed=Count("id", filter=Q(event_type="login_failed")),
        registrations=Count("id", filter=Q(event_type="registration_success")),
        lockouts=Count("id", filter=Q(event_type="account_locked")),
        alerts=Count("id", filter=Q(severity="critical")),
        hp_hits=Count("id", filter=Q(event_type__in=HONEYPOT_EVENTS)),
        hp_logins=Count("id", filter=Q(event_type="honeypot_trap_login")),
        hp_form=Count("id", filter=Q(event_type="honeypot_triggered")),
    )
    stats["hp_total"] = SecurityEvent.objects.filter(event_type__in=HONEYPOT_EVENTS).count()
    stats["blocked_ips"] = BlockedIP.objects.filter(blocked_until__gt=now).count()
    return stats


def _event_json(e):
    local = timezone.localtime(e.timestamp)
    return {"id": e.id, "time": local.strftime("%H:%M:%S"), "date": f"{local.day} {local:%b}",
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
    now = timezone.now()
    locked_first = Case(When(locked_until__gt=now, then=Value(0)), default=Value(1))
    users = User.objects.order_by(locked_first, "-date_joined", "-pk")
    if q:
        cond = Q(username__icontains=q)
        if "@" in q:   # emails are encrypted: exact match through the blind index
            cond |= Q(email_index=crypto.blind_index(q))
        users = users.filter(cond)
    if role in ("user", "admin"):
        users = users.filter(role=role)
    by_status = {
        "active": Q(is_active=True), "inactive": Q(is_active=False), "locked": Q(locked_until__gt=now),
        "2fa": Q(totp_enabled=True), "no2fa": Q(totp_enabled=False),
    }
    if status in by_status:
        users = users.filter(by_status[status])
    page, qs = _page(request, users, 25)
    page.object_list = _add_wrong_passwords(page.object_list)
    totals = User.objects.aggregate(
        total=Count("id"), admins=Count("id", filter=Q(role="admin") | Q(is_superuser=True)),
        inactive=Count("id", filter=Q(is_active=False)), locked=Count("id", filter=Q(locked_until__gt=now)),
        with_2fa=Count("id", filter=Q(totp_enabled=True)))
    return render(request, "monitoring/users.html", {
        "page": page, "qs": qs, "q": q, "role": role, "status": status, "totals": totals, "now": now})


# Events that record the user an admin acted on in details["target"].
TARGET_EVENTS = ("admin_viewed_user", "admin_user_action")


@permission_required("users.view_all")
@require_GET
def user_detail(request, pk):
    target = get_object_or_404(User, pk=pk)
    # SECURITY/GDPR: viewing someone's personal data is itself audited.
    log_event(request, "admin_viewed_user", username=request.user.username, target=target.username)
    # Their own events, plus admin actions ON them, newest 50. Two separate queries, each on its own
    # index (an OR of the two can make the database scan the whole log), merged here.
    own = SecurityEvent.objects.for_username(target.username)[:50]
    acted_on = SecurityEvent.objects.filter(event_type__in=TARGET_EVENTS, details__target=target.username)[:50]
    events = sorted({e.id: e for e in [*own, *acted_on]}.values(),
                    key=lambda e: (e.timestamp, e.id), reverse=True)[:50]
    return render(request, "monitoring/user_detail.html", {
        "target": target,
        "events": events,
        "is_self": target.pk == request.user.pk,
        "wrong_24h": SecurityEvent.objects.wrong_passwords_24h([target.username]).get(target.username.lower(), 0),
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
        return _refuse(request, "Unknown action.", back)
    # SECURITY: an admin cannot change their OWN account here (no accidental
    # self-lockout, and a hijacked admin session cannot quietly cover itself).
    if target.pk == request.user.pk:
        return _refuse(request, "You cannot change your own account from the admin panel.", back)
    removes_admin = action in ("make_user", "deactivate") and target.is_admin
    if removes_admin and _active_admins() <= 1:
        return _refuse(request, "This is the last active admin - promote someone else first.", back)
    if action == "make_user" and target.is_superuser:
        return _refuse(request, "Superusers are always admins. Change this in the Django admin.", back)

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


@permission_required("users.manage")
@require_POST   # SECURITY: POST-only, so CSRF-protected
def delete_user(request, pk):
    """
    Permanently delete an account. Its password history and backup codes go with it (CASCADE);
    invitations it sent are kept (invited_by -> NULL). The audit log keeps every past event,
    because events store the username as text, not a link to the account.
    """
    target = get_object_or_404(User, pk=pk)
    back = redirect("monitoring:user_detail", pk=target.pk)
    # SECURITY: same guards as the other user actions.
    if target.pk == request.user.pk:
        return _refuse(request, "You cannot delete your own account from the admin panel.", back)
    if target.is_superuser:
        return _refuse(request, "Superusers can only be deleted in the Django admin.", back)
    if target.is_admin and target.is_active and _active_admins() <= 1:
        return _refuse(request, "This is the last active admin - promote someone else first.", back)
    # Deleting cannot be undone, so the admin must type the username: no deleting by a stray click.
    if request.POST.get("confirm_username", "").strip() != target.username:
        return _refuse(request, f"Type the username {target.username} exactly to confirm the delete.", back)
    username = target.username
    target.delete()
    log_event(request, "admin_user_deleted", username=request.user.username, severity="critical",
              target=username, role=target.role)
    messages.success(request, f"Account {username} deleted.")
    return redirect("monitoring:users")


@permission_required("users.manage")
@require_http_methods(["GET", "POST"])
@rate_limit("send_invite", methods=("POST",))
def invitations(request):
    """
    The ONLY way to add a user: the admin enters their email, and they get a
    single-use sign-up link. The raw link exists only in that email.
    """
    form = InviteForm(request.POST or None)
    if request.method == "POST" and form.is_valid():
        email = form.cleaned_data["email"]
        invitation, token = Invitation.create_for(email, request.user, settings.INVITE_TTL_HOURS)
        link = request.build_absolute_uri(reverse("accounts:invite_link", args=[token]))
        if invites.send_invite_email(email, link, request.user.username):
            log_event(request, "invite_sent", username=request.user.username, invite=invitation.pk)
            messages.success(request, f"Invitation sent to {email}. The link works once, for "
                                      f"{settings.INVITE_TTL_HOURS} hours.")
            if settings.EMAIL_BACKEND.endswith("console.EmailBackend"):
                messages.info(request, "Development mode: no email server is set up, so the email was printed "
                                       "in the terminal where runserver is running.")
        else:
            invitation.delete()   # a link nobody received must not stay valid
            log_event(request, "invite_send_failed", username=request.user.username, severity="warning")
            messages.error(request, "The invitation email could not be sent. Check EMAIL_HOST_USER and "
                                    "EMAIL_HOST_PASSWORD in .env, then try again.")
        return redirect("monitoring:invitations")
    page, qs = _page(request, Invitation.objects.select_related("invited_by"), 25)
    return render(request, "monitoring/invitations.html", {"form": form, "page": page, "qs": qs,
                                                           "hours": settings.INVITE_TTL_HOURS})


@permission_required("users.manage")
@require_POST
def revoke_invite(request, pk):
    invitation = get_object_or_404(Invitation, pk=pk, used_at__isnull=True)
    email = invitation.email
    invitation.delete()
    log_event(request, "invite_revoked", username=request.user.username, severity="warning", invite=pk)
    messages.success(request, f"Invitation for {email} revoked. Its link no longer works.")
    return redirect("monitoring:invitations")


@permission_required("events.view_all")
@require_GET
def events_list(request):
    events = SecurityEvent.objects.defer("user_agent")      # not shown on this page
    etype = request.GET.get("type", "")[:50]
    severity = request.GET.get("severity", "")
    last24 = request.GET.get("period") == "24h"             # the Security monitor's figures link here with this
    q = request.GET.get("q", "").strip()[:150]
    if etype == "honeypot":                                   # every kind of honeypot hit
        events = events.filter(event_type__in=HONEYPOT_EVENTS)
    elif etype:
        events = events.filter(event_type=etype)
    if severity in ("info", "warning", "critical"):
        events = events.filter(severity=severity)
    if last24:
        events = events.filter(timestamp__gte=timezone.now() - timedelta(hours=24))
    if q:
        cond = Q(username__icontains=q)
        if q[:1].isdigit() or ":" in q:   # looks like an IP address
            cond |= Q(ip_address__startswith=q)
        events = events.filter(cond)
    page, qs = _page(request, events, 50)
    return render(request, "monitoring/events.html", {
        "page": page, "qs": qs, "types": _event_types(), "etype": etype, "severity": severity, "last24": last24,
        "q": q})


def _event_types():
    """Event types for the filter menu. A DISTINCT over the whole log is slow once it is large,
    so the list is cached for a minute (a brand-new type shows up within that minute)."""
    return cache.get_or_set("event_types", lambda: list(
        SecurityEvent.objects.order_by("event_type").values_list("event_type", flat=True).distinct()), 60)


@permission_required("honeypot.manage")
@require_http_methods(["GET", "POST"])
def honeypot(request):
    config = HoneypotConfig.load()
    form = HoneypotConfigForm(request.POST or None, instance=config)
    if request.method == "POST" and form.is_valid():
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
        "last_id": _last_event_id(),
        "top_ips": (hits.exclude(ip_address=None).values("ip_address").annotate(n=Count("id")).order_by("-n")[:8]),
        "top_usernames": (hits.filter(event_type="honeypot_trap_login").exclude(username="")
                          .values("username").annotate(n=Count("id")).order_by("-n")[:8]),
        "blocked": BlockedIP.objects.filter(Q(reason__istartswith="honeypot") | Q(reason__istartswith="bot detected"),
                                            blocked_until__gt=now),
        "blocked_now": set(BlockedIP.objects.filter(blocked_until__gt=now).values_list("ip_address", flat=True)),
        "my_ip": get_client_ip(request),
        "block_hours": MANUAL_BLOCK_HOURS,
        "trap_urls": ["/" + p + ("/" if "." not in p.rsplit("/", 1)[-1] else "") for p in config.paths()],
    })


# ------------------------------------------------------------ error pages
# SECURITY: generic error pages - no stack traces, versions or paths leak to the client.
def _error_page(request, code, message):
    return render(request, "monitoring/error.html", {"code": code, "message": message}, status=code)


def csrf_failure(request, reason=""):
    """A failed CSRF check may mean a forged cross-site request - log it."""
    log_event(request, "csrf_failure", severity="warning", reason=reason)
    return _error_page(request, 403, "Your form expired or the request was invalid. Reload the page and try again.")


def error_403(request, exception=None):
    return _error_page(request, 403, "Access denied.")


def error_404(request, exception=None):
    return _error_page(request, 404, "Page not found.")


def error_500(request):
    return _error_page(request, 500, "Something went wrong.")
