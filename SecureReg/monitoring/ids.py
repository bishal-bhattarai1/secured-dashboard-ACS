"""
monitoring/ids.py - lightweight rule-based Intrusion Detection System.

Every logged security event is analysed here. Rules (thresholds in settings):

  R1  BRUTE FORCE           many failed logins from ONE IP          -> block IP
  R2  CREDENTIAL STUFFING   one IP trying MANY different usernames  -> block IP
  R3  DISTRIBUTED ATTACK    MANY IPs failing against ONE username   -> critical alert
                            (a botnet dodging per-IP limits; account lockout
                            still protects the account)
  R4  ATTACK PROBING        repeated SQLi/XSS/traversal signatures  -> block IP
  R5  BOT TRAP              hidden honeypot field filled in         -> block IP
  R6  FAKE ADMIN LOGIN      login attempt on a decoy admin page     -> block IP
                            (plain visits: after N visits from one IP)
  R5/R6 follow the admin's Honeypot settings (on/off, block length).

SECURITY: rate limiting slows one client down; the IDS looks at PATTERNS
across time, IPs and accounts, and responds automatically (temporary block)
so an attack is contained even when nobody is watching the dashboard.
Blocks are temporary so a shared/NAT IP is not banned forever.
"""
import re
from datetime import timedelta

from django.conf import settings
from django.utils import timezone

from .models import BlockedIP, HoneypotConfig, SecurityEvent

# --- Attack signatures (R4). DETECTION only: the ORM's parameterised queries
# and template auto-escaping already neutralise these. Logging them reveals
# reconnaissance before an attacker finds a real weakness.
SIGNATURES = {
    "sql_injection": re.compile(r"('|%27)\s*(or|and)\s+[\w'\"]+\s*=|union(\s|\+|/\*.*\*/)+select|;\s*drop\s+table|"
                                r"\bsleep\s*\(|benchmark\s*\(|--\s*$|/\*.*\*/", re.I),
    "xss": re.compile(r"<\s*script|javascript\s*:|on(error|load|mouseover|focus)\s*=|<\s*iframe|<\s*svg[^>]*on\w+", re.I),
    "path_traversal": re.compile(r"(\.\./|\.\.\\|%2e%2e%2f|%2e%2e/)", re.I),
    "command_injection": re.compile(r"(;|\|\||&&)\s*(cat|ls|wget|curl|bash|sh|nc)\b|\$\([^)]*\)|`[^`]+`", re.I),
}
# Never scan secret fields: passwords may legitimately contain "<script" etc.,
# and we must not risk logging them.
SKIP_FIELDS = {"password", "password1", "password2", "old_password", "new_password1",
               "new_password2", "csrfmiddlewaretoken", "captcha_answer", "code"}


def detect_signatures(params):
    """Return a list of (field, attack_type) found in a dict-like of parameters."""
    hits = []
    for field, values in params.lists():
        if field.lower() in SKIP_FIELDS:
            continue
        for value in values:
            for name, pattern in SIGNATURES.items():
                if pattern.search(value[:2000]):
                    hits.append((field, name))
    return hits


def is_blocked(ip):
    if not ip:
        return False
    return BlockedIP.objects.filter(ip_address=ip, blocked_until__gt=timezone.now()).exists()


def block_ip(ip, reason, seconds=None, request=None):
    if not ip:
        return
    seconds = seconds or settings.IDS_BLOCK_SECONDS
    until = timezone.now() + timedelta(seconds=seconds)
    BlockedIP.objects.update_or_create(ip_address=ip, defaults={
        "reason": reason[:200], "blocked_at": timezone.now(), "blocked_until": until})
    _alert("ids_ip_blocked", ip, "", reason=reason, block_seconds=seconds)


def _alert(event_type, ip, username, **details):
    # Recorded directly (not via log_event) so alerts cannot recurse into the IDS.
    import logging
    SecurityEvent.objects.create(event_type=event_type, severity="critical", ip_address=ip,
                                 username=username or "", details={k: str(v) for k, v in details.items()})
    logging.getLogger("security").critical(event_type, extra={"event": {
        "event_type": event_type, "ip": ip, "username": username, "details": details}})


def analyse_event(event):
    if event.event_type.startswith("ids_"):
        return
    ip = event.ip_address
    since = timezone.now() - timedelta(seconds=settings.IDS_WINDOW_SECONDS)
    recent = SecurityEvent.objects.filter(timestamp__gte=since)

    if event.event_type == "login_failed":
        if ip and not is_blocked(ip):
            from_ip = recent.filter(event_type="login_failed", ip_address=ip)
            failures = from_ip.count()
            # R1 - brute force
            if failures >= settings.IDS_BRUTE_FORCE_THRESHOLD:
                block_ip(ip, f"Brute force: {failures} failed logins in "
                             f"{settings.IDS_WINDOW_SECONDS // 60} min")
                return
            # R2 - credential stuffing
            distinct_users = from_ip.values("username").distinct().count()
            if distinct_users >= settings.IDS_STUFFING_USERNAME_THRESHOLD:
                block_ip(ip, f"Credential stuffing: {distinct_users} usernames tried")
                return
        # R3 - distributed attack on one account (alert once per window)
        if event.username:
            ips = (recent.filter(event_type="login_failed", username__iexact=event.username)
                   .exclude(ip_address=None).values("ip_address").distinct().count())
            already = recent.filter(event_type="ids_distributed_attack", username__iexact=event.username).exists()
            if ips >= settings.IDS_DISTRIBUTED_IP_THRESHOLD and not already:
                _alert("ids_distributed_attack", None, event.username, distinct_ips=ips)

    elif event.event_type == "attack_signature" and ip and not is_blocked(ip):
        # R4 - repeated probing
        count = recent.filter(event_type="attack_signature", ip_address=ip).count()
        if count >= settings.IDS_SIGNATURE_BLOCK_THRESHOLD:
            block_ip(ip, f"Attack probing: {count} malicious payloads")

    elif event.event_type in HONEYPOT_EVENTS and ip:
        _honeypot_rule(event, recent)


HONEYPOT_EVENTS = ("honeypot_triggered", "honeypot_trap_login", "honeypot_trap_visit")
# Security records only admins may see - never shown on a user's own "Recent activity".
ADMIN_ONLY_EVENTS = HONEYPOT_EVENTS + ("honeypot_settings_changed", "attack_signature", "ids_ip_blocked",
                                       "ids_distributed_attack", "ip_unblocked",
                                       "ip_blocked_by_admin", "bot_too_fast",
                                       "captcha_bot_drag", "unauthorised_dashboard_access")


def _honeypot_rule(event, recent):
    if event.details.get("admin_test") == "yes":   # a signed-in admin testing the trap
        return
    config = HoneypotConfig.load()
    ip = event.ip_address
    if not config.auto_block_enabled or is_blocked(ip):
        return
    seconds = config.block_minutes * 60
    if event.event_type == "honeypot_triggered":
        # R5 - only bots fill a field that humans cannot see
        block_ip(ip, "Bot detected: honeypot field filled", seconds)
    elif event.event_type == "honeypot_trap_login":
        # R6 - nobody legitimate logs in on a decoy admin page
        block_ip(ip, f"Honeypot: login attempt on decoy /{event.path.strip('/')}", seconds)
    else:
        visits = recent.filter(event_type="honeypot_trap_visit", ip_address=ip).exclude(
            details__admin_test="yes").count()
        if visits >= config.visit_block_threshold:
            block_ip(ip, f"Honeypot: {visits} visits to decoy admin pages", seconds)
