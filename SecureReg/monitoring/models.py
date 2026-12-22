"""
monitoring/models.py - persistent security audit trail and IP block-list.
"""
from django.db import models
from django.utils import timezone


class SecurityEvent(models.Model):
    """
    One row per security-relevant event (who, what, when, from where).

    SECURITY: an audit trail supports incident response and forensics
    ("which IPs tried this account?") and is the data source for intrusion
    detection. Passwords, codes and tokens are NEVER stored here.
    """
    SEVERITY_CHOICES = [("info", "Info"), ("warning", "Warning"), ("critical", "Critical")]

    timestamp = models.DateTimeField(default=timezone.now, db_index=True)
    event_type = models.CharField(max_length=50, db_index=True)
    severity = models.CharField(max_length=10, choices=SEVERITY_CHOICES, default="info")
    username = models.CharField(max_length=150, blank=True, db_index=True)
    ip_address = models.GenericIPAddressField(null=True, blank=True, db_index=True)
    user_agent = models.CharField(max_length=256, blank=True)
    path = models.CharField(max_length=256, blank=True)
    details = models.JSONField(default=dict, blank=True)

    class Meta:
        ordering = ["-timestamp"]

    def __str__(self):
        return f"{self.timestamp:%Y-%m-%d %H:%M:%S} {self.event_type} {self.username} {self.ip_address}"


class BlockedIP(models.Model):
    """IPs automatically (or manually) blocked by the intrusion detection system."""
    ip_address = models.GenericIPAddressField(unique=True)
    reason = models.CharField(max_length=200)
    blocked_at = models.DateTimeField(default=timezone.now)
    blocked_until = models.DateTimeField()

    class Meta:
        ordering = ["-blocked_at"]

    def is_active(self):
        return self.blocked_until > timezone.now()

    def __str__(self):
        return f"{self.ip_address} until {self.blocked_until:%Y-%m-%d %H:%M}"
