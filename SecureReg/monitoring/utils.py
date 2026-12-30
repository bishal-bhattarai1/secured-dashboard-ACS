"""
monitoring/utils.py - helpers for identifying the client safely.
"""
import ipaddress
import re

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


# Order matters: Edge, Opera and others also say "Chrome", and Chrome also says "Safari".
_BROWSERS = [(name, re.compile(pattern)) for name, pattern in (
    ("Edge", r"(?:Edg|EdgA|EdgiOS|Edge)/(\d+)"),
    ("Opera", r"(?:OPR|OPiOS|OPT|Opera)/(\d+)"),
    ("Samsung Internet", r"SamsungBrowser/(\d+)"),
    ("Vivaldi", r"Vivaldi/(\d+)"),
    ("Yandex", r"YaBrowser/(\d+)"),
    ("UC Browser", r"UCBrowser/(\d+)"),
    ("Firefox", r"(?:Firefox|FxiOS)/(\d+)"),
    ("Chrome", r"(?:Chrome|CriOS)/(\d+)"),
    ("Safari", r"Version/(\d+)\S* (?:Mobile/\S+ )?Safari/"),
    ("Internet Explorer", r"(?:MSIE |Trident/.*rv:)(\d+)"),
)]
_SYSTEMS = (("Android", "Android"), ("iPhone", "iPhone"), ("iPad", "iPad"), ("Windows", "Windows"),
            ("CrOS", "ChromeOS"), ("Macintosh", "macOS"), ("Linux", "Linux"))


def browser_name(user_agent):
    """
    'Chrome 159 on Windows' from a User-Agent header, or "" if none was sent.

    SECURITY: the client chooses this header, so it can be faked. It is shown
    as a hint for people and must never decide whether something is allowed.
    """
    if not user_agent:
        return ""
    found = ((name, pattern.search(user_agent)) for name, pattern in _BROWSERS)
    browser = next((f"{name} {match[1]}" for name, match in found if match), None)
    if browser is None:
        return "Other"   # scripts and tools such as curl; the admin site shows the full header
    system = next((label for mark, label in _SYSTEMS if mark in user_agent), None)
    return f"{browser} on {system}" if system else browser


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
