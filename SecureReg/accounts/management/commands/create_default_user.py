"""
TEMPORARY - development only. Remove before submission / deployment.

Creates (or resets) a default admin-role account so the app can be used
without registering first:

    python manage.py create_default_user

To remove later:
    1. python manage.py shell -c "from accounts.models import User; User.objects.filter(username__iexact='bbishal').delete()"
    2. delete this file (accounts/management/commands/create_default_user.py)
"""
from django.core.management.base import BaseCommand

from accounts.models import PasswordHistory, User

DEFAULT_USERNAME = "bbishal"
DEFAULT_PASSWORD = "Bishal@123#$"
DEFAULT_EMAIL = "bishalbhattarai221@gmail.com"


class Command(BaseCommand):
    help = "TEMPORARY: create or reset the default 'bbishal' admin account."

    def handle(self, *args, **options):
        user = User.objects.filter(username__iexact=DEFAULT_USERNAME).first()
        created = user is None
        if created:
            user = User(username=DEFAULT_USERNAME)
        # set_password hashes with the project's Argon2id + pepper hasher.
        user.set_password(DEFAULT_PASSWORD)
        user.email = DEFAULT_EMAIL   # encrypted + blind-indexed by the model
        user.role = User.Role.ADMIN
        user.is_active = True
        user.failed_login_count = 0
        user.locked_until = None
        user.save()
        PasswordHistory.record(user, keep=5)
        verb = "Created" if created else "Reset"
        self.stdout.write(self.style.WARNING(
            f"{verb} default account '{DEFAULT_USERNAME}' (role: admin). "
            "TEMPORARY - remove before deployment."
        ))
