"""
python manage.py unblock_ip 127.0.0.1      remove one IP from the block-list
python manage.py unblock_ip --all          remove every block

Recovery tool: if an admin's own IP gets blocked, the admin panel cannot be
reached from it, so blocks can also be lifted from the server's command line.
"""
from django.core.management.base import BaseCommand, CommandError

from monitoring.models import BlockedIP


class Command(BaseCommand):
    help = "Remove IP addresses from the intrusion-detection block-list."

    def add_arguments(self, parser):
        parser.add_argument("ip", nargs="?")
        parser.add_argument("--all", action="store_true")

    def handle(self, *args, ip=None, all=False, **options):
        if all:
            n, _ = BlockedIP.objects.all().delete()
        elif ip:
            n, _ = BlockedIP.objects.filter(ip_address=ip).delete()
        else:
            raise CommandError("Give an IP address or --all.")
        self.stdout.write(self.style.SUCCESS(f"Removed {n} block(s)."))
