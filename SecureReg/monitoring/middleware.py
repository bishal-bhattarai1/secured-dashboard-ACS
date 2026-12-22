"""
monitoring/middleware.py - enforce IDS blocks and detect attack payloads.
"""
from django.shortcuts import render

from .audit import log_event
from .ids import detect_signatures, is_blocked
from .utils import get_client_ip


class IntrusionDetectionMiddleware:
    """
    SECURITY:
    1. Requests from IPs blocked by the IDS are refused with 403 BEFORE any
       view, session or form processing runs (cheap, early rejection).
    2. Query strings and form fields are scanned for SQLi/XSS/traversal
       signatures. A hit is LOGGED (not blocked on its own - false positives
       must not lock out real users); repeated hits trigger an IDS block.
    """

    def __init__(self, get_response):
        self.get_response = get_response

    def __call__(self, request):
        ip = get_client_ip(request)
        if is_blocked(ip):
            return render(request, "monitoring/blocked.html", status=403)

        hits = detect_signatures(request.GET)
        if request.method == "POST" and request.content_type == "application/x-www-form-urlencoded":
            hits += detect_signatures(request.POST)
        for field, attack in hits[:5]:
            log_event(request, "attack_signature", severity="warning", attack=attack, field=field)

        return self.get_response(request)
