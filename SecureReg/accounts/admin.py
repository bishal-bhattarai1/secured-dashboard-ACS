"""
accounts/admin.py - user management in the Django admin.

SECURITY:
- Secrets (TOTP secret, encrypted email, blind index, password hash) are
  read-only or hidden, so an administrator cannot view or overwrite them.
- Email is shown (decrypted) but is READ-ONLY: it is fixed by the
  invitation the account was created from (see User.email).
"""
from django import forms
from django.contrib import admin
from django.contrib.auth.admin import UserAdmin
from django.contrib.auth.forms import UserChangeForm

from .models import BackupCode, PasswordHistory, User


class SecureUserChangeForm(UserChangeForm):
    # disabled=True: Django ignores any submitted value and keeps the initial one,
    # so even a hand-crafted POST cannot change the email.
    email = forms.EmailField(required=False, disabled=True, help_text="Set by the invitation. Cannot be changed.")

    class Meta(UserChangeForm.Meta):
        model = User
        fields = "__all__"

    def __init__(self, *args, **kwargs):
        super().__init__(*args, **kwargs)
        if self.instance and self.instance.pk:
            self.fields["email"].initial = self.instance.email   # decrypted for display


@admin.register(User)
class SecureUserAdmin(UserAdmin):
    form = SecureUserChangeForm
    list_display = ("username", "email", "role", "is_active", "totp_enabled", "locked_until", "last_login", "last_login_ip")
    list_filter = ("role", "is_active", "totp_enabled")
    search_fields = ("username",)   # email is encrypted, so it cannot be searched with SQL
    readonly_fields = ("totp_secret_encrypted", "totp_last_used_step", "password_changed_at",
                       "failed_login_count", "lockout_count", "last_login", "last_login_ip", "date_joined")
    fieldsets = (
        (None, {"fields": ("username", "password")}),
        ("Personal info", {"fields": ("first_name", "last_name", "email")}),
        ("Access", {"fields": ("role", "is_active", "is_superuser", "groups", "user_permissions")}),
        ("Security", {"fields": ("password_changed_at", "failed_login_count", "lockout_count", "locked_until",
                                 "last_login", "last_login_ip", "totp_enabled", "totp_secret_encrypted",
                                 "totp_last_used_step", "date_joined")}),
    )
    actions = ["unlock_accounts"]

    @admin.action(description="Unlock selected accounts")
    def unlock_accounts(self, request, queryset):
        queryset.update(locked_until=None, failed_login_count=0, lockout_count=0)


@admin.register(PasswordHistory)
class PasswordHistoryAdmin(admin.ModelAdmin):
    list_display = ("user", "created_at")
    exclude = ("password_hash",)


@admin.register(BackupCode)
class BackupCodeAdmin(admin.ModelAdmin):
    list_display = ("user", "used_at")
    exclude = ("code_hash",)
