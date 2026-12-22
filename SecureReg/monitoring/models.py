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


class HoneypotConfig(models.Model):
    """
    Honeypot settings, changed by admins on the Honeypot page (one row, pk=1).

    Two kinds of honeypot:
    - FORM TRAP: the hidden "website" field on sign-up/login. People never
      see it; bots that fill in every field do.
    - FAKE ADMIN LOGIN: decoy pages at paths attackers scan for (/admin/,
      /wp-login.php ...). The real admin lives at settings.ADMIN_URL, so
      anyone trying to log in at a decoy is, by definition, probing.
    """
    DEFAULT_TRAP_PATHS = "admin/\nadministrator/\nwp-admin/\nwp-login.php\nphpmyadmin/\nadmin.php\nlogin.php"

    form_trap_enabled = models.BooleanField(default=True, help_text="Hidden field on sign-up and login forms.")
    fake_admin_enabled = models.BooleanField(default=True, help_text="Decoy admin login pages at the paths below.")
    auto_block_enabled = models.BooleanField(default=True, help_text="Block the IP of anything that falls into a trap.")
    block_minutes = models.PositiveIntegerField(default=60)
    visit_block_threshold = models.PositiveIntegerField(
        default=3, help_text="Decoy page VISITS (GET) from one IP before it is blocked. A login attempt blocks at once.")
    trap_paths = models.TextField(default=DEFAULT_TRAP_PATHS, help_text="One path per line.")
    updated_at = models.DateTimeField(auto_now=True)
    updated_by = models.CharField(max_length=150, blank=True)

    def __str__(self):
        return "Honeypot settings"

    @classmethod
    def load(cls):
        obj, _ = cls.objects.get_or_create(pk=1)
        return obj

    def paths(self):
        return [p.strip().strip("/").lower() for p in self.trap_paths.splitlines() if p.strip().strip("/")]
