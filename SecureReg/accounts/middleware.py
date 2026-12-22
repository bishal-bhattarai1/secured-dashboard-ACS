"""
accounts/middleware.py - HTTP security headers and session idle timeout.
"""
import time

from django.conf import settings
from django.contrib import messages
from django.contrib.auth import logout
from django.shortcuts import redirect
from django.urls import reverse

from monitoring.audit import log_event

from . import password_policy


class SecurityHeadersMiddleware:
    """
    Adds the headers that Django 5's SecurityMiddleware does not set itself.

    SECURITY:
    - Content-Security-Policy: the browser only runs scripts/styles from our
      own origin. Even if an attacker injects HTML, inline <script> and
      onclick=... handlers will not execute (XSS mitigation).
    - Permissions-Policy: switches off camera, microphone, geolocation etc.
      that this site never needs, shrinking what injected code could abuse.
    - Cache-Control: no-store on HTML pages so pages showing personal data
      (or the 2FA QR code) are not kept in the browser/proxy cache, where the
      next user of a shared computer could see them with the Back button.
    """

    def __init__(self, get_response):
        self.get_response = get_response

    def __call__(self, request):
        response = self.get_response(request)
        response.setdefault("Content-Security-Policy", settings.CONTENT_SECURITY_POLICY)
        response.setdefault("Permissions-Policy", settings.PERMISSIONS_POLICY)
        response.setdefault("Cross-Origin-Resource-Policy", "same-origin")
        if response.get("Content-Type", "").startswith("text/html"):
            response["Cache-Control"] = "no-store, no-cache, must-revalidate, private"
            response["Pragma"] = "no-cache"
        return response


class SessionIdleTimeoutMiddleware:
    """
    SECURITY: logs out a session that has been inactive for
    SESSION_IDLE_TIMEOUT_SECONDS. This limits the window in which an
    unattended computer or a stolen session cookie can be used. (The
    absolute lifetime is SESSION_COOKIE_AGE in settings.)
    """

    def __init__(self, get_response):
        self.get_response = get_response

    def __call__(self, request):
        if request.user.is_authenticated:
            now = int(time.time())
            last = request.session.get("last_activity", now)
            if now - last > settings.SESSION_IDLE_TIMEOUT_SECONDS:
                username = request.user.username
                logout(request)   # flushes the session and rotates the key
                log_event(request, "session_timeout", username=username)
                messages.info(request, "You were logged out after a period of inactivity.")
                return redirect(settings.LOGIN_URL)
            # Background "live" polling from an open admin page is NOT user
            # activity: otherwise an unattended screen would never time out.
            if request.headers.get("X-Live-Poll") != "1":
                request.session["last_activity"] = now
        return self.get_response(request)


class PasswordExpiryMiddleware:
    """
    SECURITY: once a password is older than PASSWORD_MAX_AGE, a logged-in
    user can reach ONLY the change-password page (plus sign-out and the
    strength API the page uses). Every other request is redirected there, so
    an expired password cannot keep being used. The warning banner before
    expiry comes from accounts/context_processors.py.
    """

    def __init__(self, get_response):
        self.get_response = get_response

    def __call__(self, request):
        user = getattr(request, "user", None)
        if user is not None and password_policy.is_expired(user):
            change_url = reverse("accounts:change_password")
            allowed = (change_url, reverse("accounts:logout"), reverse("password_strength_api"))
            if request.path not in allowed and not request.path.startswith("/" + settings.STATIC_URL.lstrip("/")):
                if not request.session.get("password_expired_logged"):
                    request.session["password_expired_logged"] = True
                    log_event(request, "password_expired", username=user.username, severity="info")
                messages.warning(request, "Your password has expired. Choose a new one to continue.")
                return redirect(change_url)
        return self.get_response(request)
