"""
monitoring/audit.py - single entry point for recording security events.

Every security event goes to TWO places:
  1. the SecurityEvent table - queried by the admin dashboard and the IDS;
  2. logs/security.log (JSON lines) - an append-only file that survives even
     if the database is tampered with, and can be forwarded to a SIEM.

SECURITY: callers pass only metadata. Passwords, TOTP codes, CAPTCHA answers
and session ids must never be logged; `_REDACT` is a safety net in case a
developer passes one by mistake.
"""
import logging
import re

from .models import SecurityEvent
from .utils import get_client_ip, sanitize_for_log

logger = logging.getLogger("security")

_REDACT = {"password", "password1", "password2", "new_password1", "new_password2", "old_password",
           "code", "token", "otp", "captcha_answer", "secret", "csrfmiddlewaretoken"}
# Invitation links carry a secret token in the path (/accounts/invite/<token>/).
_TOKEN_PATH = re.compile(r"^(/accounts/invite/)[^/]+")
_LEVELS = {"info": logging.INFO, "warning": logging.WARNING, "critical": logging.CRITICAL}


def log_event(request, event_type, username="", severity="info", **details):
    clean_details = {
        sanitize_for_log(k, 50): ("[REDACTED]" if k.lower() in _REDACT else sanitize_for_log(v))
        for k, v in details.items()
    }
    ip = get_client_ip(request)
    ua = sanitize_for_log(request.META.get("HTTP_USER_AGENT", ""), 256) if request is not None else ""
    path = sanitize_for_log(_TOKEN_PATH.sub(r"\1[REDACTED]", request.path), 256) if request is not None else ""
    username = sanitize_for_log(username, 150)

    event = SecurityEvent.objects.create(
        event_type=event_type, severity=severity, username=username,
        ip_address=ip, user_agent=ua, path=path, details=clean_details,
    )
    logger.log(_LEVELS.get(severity, logging.INFO), event_type, extra={"event": {
        "event_type": event_type, "severity": severity, "username": username,
        "ip": ip, "path": path, "details": clean_details,
    }})

    # Feed the intrusion detection system (imported here to avoid a cycle).
    from .ids import analyse_event
    analyse_event(event)
    return event
