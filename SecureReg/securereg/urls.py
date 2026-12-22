"""
securereg/urls.py - top-level URL routing.

SECURITY: the admin path comes from settings.ADMIN_URL so it is not at the
predictable /admin/ that bots scan for.
"""
from django.conf import settings
from django.contrib import admin
from django.shortcuts import redirect
from django.urls import include, path

from accounts.views import password_strength_api

admin.site.site_header = "SecureReg administration"

urlpatterns = [
    path("", lambda request: redirect("accounts:dashboard" if request.user.is_authenticated else "accounts:login")),
    path("accounts/", include("accounts.urls")),
    path("captcha/", include("captcha.urls")),
    # POST-only JSON endpoint for the live strength meter (CSRF protected, rate limited).
    path("api/password-strength/", password_strength_api, name="password_strength_api"),
    path("monitoring/", include("monitoring.urls")),
    path(settings.ADMIN_URL, admin.site.urls),
]

# Custom error pages: never leak stack traces or framework details.
handler403 = "monitoring.views.error_403"
handler404 = "monitoring.views.error_404"
handler500 = "monitoring.views.error_500"
