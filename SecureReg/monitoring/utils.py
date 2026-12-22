"""
monitoring/utils.py - helpers for identifying the client safely.
"""
import ipaddress

from django.conf import settings


def get_client_ip(request):
    """
    Return the client's IP address.

    SECURITY: the X-Forwarded-For header can be set to anything by the
    client. If we trusted it blindly, an attacker could rotate fake IPs to
    bypass rate limiting and IP blocking, or frame an innocent IP. We only
    read it when TRUSTED_PROXY_COUNT says a known reverse proxy is in front,
    and then take the entry that proxy appended (counting from the right).
    """
    if request is None:
        return None
    ip = request.META.get("REMOTE_ADDR", "")
    hops = settings.TRUSTED_PROXY_COUNT
    if hops > 0:
        forwarded = [p.strip() for p in request.META.get("HTTP_X_FORWARDED_FOR", "").split(",") if p.strip()]
        if len(forwarded) >= hops:
            ip = forwarded[-hops]
    try:
        return str(ipaddress.ip_address(ip))
    except ValueError:
        return None


def sanitize_for_log(value, max_len=256):
    """
    SECURITY: prevent LOG INJECTION. Strip CR/LF and other control characters
    so an attacker cannot submit a username like "bob\\n2025-01-01 INFO
    login_success admin" to forge fake log lines, and cap the length so log
    files cannot be flooded with huge values.
    """
    if value is None:
        return ""
    text = str(value)
    text = "".join(ch if ch.isprintable() else "?" for ch in text)
    return text[:max_len]
