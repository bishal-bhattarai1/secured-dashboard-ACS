"""
monitoring/models.py - persistent security audit trail and IP block-list.
"""
from datetime import timedelta

from django.core.cache import cache
from django.db import models
from django.db.models.functions import Lower
from django.utils import timezone

from .utils import browser_name


class SecurityEventQuerySet(models.QuerySet):
    def for_username(self, username):
        """Events logged under `username`, case-insensitive, like username__iexact - but on
        PostgreSQL that compares UPPER(), which cannot use our index and scans the whole log. This
        compares LOWER() on both sides and uses event_user_lower_time_idx."""
        return self.alias(username_lower=Lower("username")).filter(username_lower=Lower(models.Value(username)))

    def wrong_passwords_24h(self, usernames):
        """{lowercase username: wrong passwords in the last 24 hours}. Unlike User.failed_login_count,
        which restarts at 0 when the account locks or the person signs in, this shows them all."""
        rows = (self.filter(event_type="login_failed", details__reason="bad_password",
                            timestamp__gte=timezone.now() - timedelta(hours=24))
                .annotate(username_lower=Lower("username"))
                .filter(username_lower__in=[u.lower() for u in usernames])
                .order_by().values_list("username_lower").annotate(n=models.Count("id")))
        return dict(rows)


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

    objects = SecurityEventQuerySet.as_manager()

    class Meta:
        ordering = ["-timestamp", "-id"]   # id breaks ties, so paging never repeats or skips a row
        indexes = [
            # "events of this type, newest first": All events filter, 24-hour counters, honeypot page
            models.Index(fields=["event_type", "-timestamp"], name="event_type_time_idx"),
            # IDS rules run after EVERY event: "this type, from this IP, in the last N minutes"
            models.Index(fields=["event_type", "ip_address", "timestamp"], name="event_type_ip_time_idx"),
            # "this user's events, newest first": user's Recent activity, admin user page, IDS rule R3
            models.Index(Lower("username"), models.F("timestamp").desc(), name="event_user_lower_time_idx"),
        ]

    @property
    def browser(self):
        """'Chrome 159 on Windows', worked out from user_agent, so older events have it too."""
        return browser_name(self.user_agent)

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

    CACHE_KEY = "honeypot_config"
    CACHE_SECONDS = 300   # safety net only: every save/delete clears the cached copy at once

    @classmethod
    def load(cls):
        """The settings row. The honeypot middleware runs on EVERY request, so the row is cached
        instead of costing a database query per page view."""
        obj = cache.get(cls.CACHE_KEY)
        if obj is None:
            obj, _ = cls.objects.get_or_create(pk=1)
            cache.set(cls.CACHE_KEY, obj, cls.CACHE_SECONDS)
        return obj

    def save(self, *args, **kwargs):
        super().save(*args, **kwargs)
        cache.delete(self.CACHE_KEY)

    def delete(self, *args, **kwargs):
        cache.delete(self.CACHE_KEY)
        return super().delete(*args, **kwargs)

    def paths(self):
        return [p.strip().strip("/").lower() for p in self.trap_paths.splitlines() if p.strip().strip("/")]

    def trap_set(self):
        """Trap paths as a set, parsed once per cached copy (used by the per-request matcher)."""
        if getattr(self, "_trap_set", None) is None:
            self._trap_set = frozenset(self.paths())
        return self._trap_set
