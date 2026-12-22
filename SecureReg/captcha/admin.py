from django.contrib import admin

from .models import CaptchaChallenge


@admin.register(CaptchaChallenge)
class CaptchaChallengeAdmin(admin.ModelAdmin):
    # SECURITY: only metadata is shown; the answer is stored as an HMAC anyway.
    list_display = ("key", "kind", "created_at", "expires_at")
    exclude = ("image", "answer_hash")
