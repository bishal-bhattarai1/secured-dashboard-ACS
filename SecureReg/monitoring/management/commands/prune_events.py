"""
python manage.py prune_events              delete events older than EVENT_RETENTION_DAYS (default 180)
python manage.py prune_events --days 30    keep only the last 30 days
python manage.py prune_events --dry-run    only report how many would go

Keeps the audit table (and every page that reads it) fast as it grows.
SECURITY: there is deliberately NO button for this in the admin panel - the
audit trail cannot be wiped from the web, only by someone with server access.
Critical events are kept unless --include-critical is given, because they
are the evidence an investigation needs. The JSON copy in logs/security.log
rotates by size on its own (settings.LOGGING).
"""
from datetime import timedelta

from django.conf import settings
from django.core.management.base import BaseCommand, CommandError
from django.utils import timezone

from monitoring.models import SecurityEvent


class Command(BaseCommand):
    help = "Delete old security events from the database."

    def add_arguments(self, parser):
        parser.add_argument("--days", type=int, default=getattr(settings, "EVENT_RETENTION_DAYS", 180))
        parser.add_argument("--include-critical", action="store_true", help="Also delete old critical events.")
        parser.add_argument("--dry-run", action="store_true")

    def handle(self, *args, days, include_critical, dry_run, **options):
        if days < 7:
            raise CommandError("Keep at least 7 days of events.")
        old = SecurityEvent.objects.filter(timestamp__lt=timezone.now() - timedelta(days=days))
        if not include_critical:
            old = old.exclude(severity="critical")
        if dry_run:
            self.stdout.write(f"{old.count()} event(s) older than {days} days would be deleted.")
            return
        n, _ = old.delete()
        self.stdout.write(self.style.SUCCESS(f"Deleted {n} event(s) older than {days} days."))
