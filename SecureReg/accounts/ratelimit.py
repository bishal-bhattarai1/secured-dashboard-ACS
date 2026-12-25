"""
accounts/ratelimit.py - per-IP rate limiting decorator.

SECURITY: limits how fast ONE client can hit sensitive endpoints, slowing
online password guessing, registration spam and 2FA code guessing. It
complements account lockout: lockout protects one ACCOUNT from many guesses;
rate limiting protects the SERVICE from one noisy CLIENT (including attacks
spread over many usernames).

Fixed-window counters in Django's cache framework. Limits come from
settings.RATE_LIMITS = {scope: (max_requests, window_seconds)}.
"""
import time
from functools import wraps

from django.conf import settings
from django.core.cache import cache
from django.shortcuts import render

from monitoring.audit import log_event
from monitoring.utils import get_client_ip


def count_hit(key, seconds):
    """Add 1 to a counter that is forgotten after `seconds`. Returns the new count."""
    cache.add(key, 0, timeout=seconds)   # atomic create-if-missing
    try:
        return cache.incr(key)
    except ValueError:                   # key expired between add and incr
        cache.set(key, 1, timeout=seconds)
        return 1


def is_rate_limited(request, scope):
    limit, window = settings.RATE_LIMITS[scope]
    ip = get_client_ip(request) or "unknown"
    bucket = int(time.time() // window)
    return count_hit(f"rl:{scope}:{ip}:{bucket}", window + 5) > limit


def rate_limit(scope, methods=("POST", "GET")):
    """Decorator: return HTTP 429 when the client exceeds the scope's limit."""
    def decorator(view):
        @wraps(view)
        def wrapper(request, *args, **kwargs):
            if request.method in methods and is_rate_limited(request, scope):
                log_event(request, "rate_limited", severity="warning", scope=scope)
                _, window = settings.RATE_LIMITS[scope]
                resp = render(request, "monitoring/error.html", {
                    "code": 429, "message": "Too many requests. Please wait a minute and try again."}, status=429)
                resp["Retry-After"] = str(window)   # tells well-behaved clients when to retry
                return resp
            return view(request, *args, **kwargs)
        return wrapper
    return decorator
