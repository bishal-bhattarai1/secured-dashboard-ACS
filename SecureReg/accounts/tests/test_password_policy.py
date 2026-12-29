"""Section 5: password storage (peppered Argon2id) and the age policy (expiry, warning, minimum age, DEMO_MODE)."""
import hashlib
import hmac
import os
import subprocess
import sys
from datetime import timedelta

from django.conf import settings
from django.contrib.auth import get_user_model
from django.contrib.auth.hashers import Argon2PasswordHasher, get_hasher, make_password
from django.core.cache import cache
from django.test import TestCase, override_settings
from django.urls import reverse
from django.utils import timezone
from django.utils.dateformat import format as date_format

from accounts.models import PasswordHistory
from monitoring.models import SecurityEvent

User = get_user_model()
OLD = "Tr4vel-Kettle-Orbit-91!"
NEW = "Quiet-Lantern-Mosaic-47"


class HasherTests(TestCase):
    def test_settings_order_and_costs(self):
        self.assertEqual(settings.PASSWORD_HASHERS[0], "accounts.hashers.PepperedArgon2PasswordHasher")
        self.assertIn("django.contrib.auth.hashers.PBKDF2PasswordHasher", settings.PASSWORD_HASHERS)
        self.assertTrue(issubclass(type(get_hasher("default")), Argon2PasswordHasher))

    @override_settings(ARGON2_TIME_COST=3, ARGON2_MEMORY_COST=65536, ARGON2_PARALLELISM=4)
    def test_argon2id_parameters(self):
        encoded = make_password(OLD)
        self.assertTrue(encoded.startswith("argon2_peppered$argon2id$"))
        self.assertIn("m=65536,t=3,p=4", encoded)

    def test_hmac_pepper_applied_before_argon2(self):
        encoded = make_password(OLD)
        peppered = hmac.new(settings.PASSWORD_PEPPER.encode(), OLD.encode(), hashlib.sha256).hexdigest()
        # The stored hash is plain Argon2id of the HMAC output, not of the password.
        self.assertTrue(Argon2PasswordHasher().verify(peppered, encoded.replace("argon2_peppered$", "argon2$", 1)))
        self.assertFalse(Argon2PasswordHasher().verify(OLD, encoded.replace("argon2_peppered$", "argon2$", 1)))


class PasswordAgeTests(TestCase):
    def setUp(self):
        cache.clear()
        self.user = User.objects.create(username="carol", email="carol@example.com")
        self.user.set_password(OLD)
        self.user.save()
        PasswordHistory.record(self.user, settings.PASSWORD_HISTORY_COUNT)
        self.client.force_login(self.user)

    def age(self, delta):
        User.objects.filter(pk=self.user.pk).update(password_changed_at=timezone.now() - delta)

    def change(self, new=NEW):
        return self.client.post(reverse("accounts:change_password"),
                                {"old_password": OLD, "new_password1": new, "new_password2": new})

    def test_fresh_password_no_banner_no_redirect(self):
        resp = self.client.get(reverse("accounts:dashboard"))
        self.assertEqual(resp.status_code, 200)
        self.assertNotContains(resp, "expires in")

    def test_warning_banner_14_days_before(self):
        self.age(timedelta(days=80))
        resp = self.client.get(reverse("accounts:dashboard"))
        self.assertContains(resp, "Your password expires in")
        self.age(timedelta(days=70))
        self.assertNotContains(self.client.get(reverse("accounts:dashboard")), "Your password expires in")

    def test_my_account_shows_the_real_dates(self):
        now = timezone.now()
        User.objects.filter(pk=self.user.pk).update(
            date_joined=now - timedelta(days=200), last_login=now, password_changed_at=now - timedelta(days=45))
        for when in (now + timedelta(seconds=1), now - timedelta(days=3), now - timedelta(days=9)):   # this sign-in first
            SecurityEvent.objects.create(event_type="login_success", username="carol", timestamp=when)
        resp = self.client.get(reverse("accounts:dashboard"))
        for days in (-200, 0, -45, 45):                       # created, last sign-in, changed, expires (90 days later)
            shown = date_format(timezone.localtime(now + timedelta(days=days)), "j M Y")
            self.assertContains(resp, f'<p class="date-main">{shown}</p>')
        self.assertEqual(resp.context["previous_sign_in"].timestamp, now - timedelta(days=3))
        self.assertIn(resp.context["password_life_left"], (50, 51))
        self.assertContains(resp, "2 of 3 protections on")

    def test_password_and_two_factor_open_from_my_account(self):
        account, *inner = (reverse(f"accounts:{n}") for n in ("dashboard", "change_password", "setup_2fa"))
        page = self.client.get(account).content.decode()
        nav = page[page.index('<nav class="nav"'):page.index("</nav>")]
        for url in inner:
            self.assertNotIn(f'href="{url}"', nav)
            self.assertIn(f'href="{url}"', page)
            self.assertContains(self.client.get(url), "Back to My account")
        self.age(timedelta(days=91))                          # expired: My account is closed until it is changed
        self.assertNotContains(self.client.get(inner[0]), "Back to My account")

    def test_expired_password_forces_change(self):
        self.age(timedelta(days=91))
        resp = self.client.get(reverse("accounts:dashboard"))
        self.assertRedirects(resp, reverse("accounts:change_password"))
        self.assertRedirects(self.client.get(reverse("accounts:setup_2fa")), reverse("accounts:change_password"))
        page = self.client.get(reverse("accounts:change_password"))
        self.assertContains(page, "Your password has expired")
        # The page's own helpers still work.
        api = self.client.post(reverse("password_strength_api"), {"password": "x"}, content_type="application/json")
        self.assertEqual(api.status_code, 200)

    def test_forced_change_ignores_min_age_and_unlocks_site(self):
        self.age(timedelta(days=91))
        self.assertRedirects(self.change(), reverse("accounts:dashboard"))
        self.assertEqual(self.client.get(reverse("accounts:dashboard")).status_code, 200)

    def test_min_age_blocks_quick_second_change(self):
        resp = self.change()
        self.assertEqual(resp.status_code, 200)
        self.assertContains(resp, "You changed your password recently")
        self.user.refresh_from_db()
        self.assertTrue(self.user.check_password(OLD))

    def test_change_allowed_after_min_age(self):
        self.age(timedelta(hours=25))
        self.assertRedirects(self.change(), reverse("accounts:dashboard"))
        self.user.refresh_from_db()
        self.assertTrue(self.user.check_password(NEW))

    def test_change_requires_current_password_and_runs_validators(self):
        self.age(timedelta(hours=25))
        resp = self.client.post(reverse("accounts:change_password"),
                                {"old_password": "wrong", "new_password1": NEW, "new_password2": NEW})
        self.assertContains(resp, "incorrect")
        resp = self.client.post(reverse("accounts:change_password"),
                                {"old_password": OLD, "new_password1": "Password2024!", "new_password2": "Password2024!"})
        self.assertContains(resp, "too easy to guess")
        resp = self.client.post(reverse("accounts:change_password"),
                                {"old_password": OLD, "new_password1": OLD, "new_password2": OLD})
        self.assertContains(resp, "cannot reuse")


class DemoModeTests(TestCase):
    def read_settings(self, demo):
        code = ("import django, os; os.environ.setdefault('DJANGO_SETTINGS_MODULE', 'securereg.settings'); "
                "django.setup(); from django.conf import settings as s; "
                "print(int(s.PASSWORD_MAX_AGE.total_seconds()), int(s.PASSWORD_MIN_AGE.total_seconds()), "
                "s.LOCKOUT_BASE_SECONDS, s.LOCKOUT_MAX_SECONDS, s.DEMO_MODE)")
        env = {**os.environ, "DEMO_MODE": demo}
        out = subprocess.run([sys.executable, "-c", code], env=env, cwd=settings.BASE_DIR,
                             capture_output=True, text=True, check=True)
        return out.stdout.split()

    def test_demo_mode_timings(self):
        self.assertEqual(self.read_settings("True"), ["180", "0", "60", "60", "True"])

    def test_normal_timings(self):
        self.assertEqual(self.read_settings("False"), [str(90 * 86400), str(24 * 3600), "60", "3600", "False"])
