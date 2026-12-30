"""
monitoring/admin.py - read-only audit log in the Django admin.

SECURITY: audit records must not be editable or deletable through the UI,
otherwise an attacker who compromised an admin account could erase their
tracks. (The JSON log file in logs/ is a second, independent copy.)
"""
from django.contrib import admin

from .models import BlockedIP, SecurityEvent


@admin.register(SecurityEvent)
class SecurityEventAdmin(admin.ModelAdmin):
    list_display = ("timestamp", "event_type", "severity", "username", "ip_address", "browser", "path")
    list_filter = ("severity", "event_type")
    search_fields = ("username", "ip_address", "event_type")
    date_hierarchy = "timestamp"

    def has_add_permission(self, request):
        return False

    def has_change_permission(self, request, obj=None):
        return False

    def has_delete_permission(self, request, obj=None):
        return False


@admin.register(BlockedIP)
class BlockedIPAdmin(admin.ModelAdmin):
    list_display = ("ip_address", "reason", "blocked_at", "blocked_until")
    search_fields = ("ip_address",)
