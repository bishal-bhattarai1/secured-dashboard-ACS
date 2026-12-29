from datetime import timedelta
from unittest import mock

from django.contrib.auth import get_user_model
from django.core.cache import cache
from django.test import TestCase, override_settings
from django.urls import reverse
from django.utils import timezone

from accounts.forms import LoginForm
from monitoring.models import SecurityEvent

from .helpers import STRONG_PASSWORD, bot_fields

User = get_user_model()
URL = reverse("accounts:login")


class LoginTests(TestCase):
    def setUp(self):
        cache.clear()
        self.user = User.objects.create_user("alice", "alice@example.com", STRONG_PASSWORD)

    def login(self, password=STRONG_PASSWORD, username="alice", **extra):
        return self.client.post(URL, {"username": username, "password": password, **bot_fields(self.client), **extra})

    def test_login_success_and_case_insensitive_username(self):
        resp = self.login(username="ALICE")
        self.assertRedirects(resp, reverse("accounts:dashboard"))
        self.assertTrue(SecurityEvent.objects.filter(event_type="login_success", username="alice").exists())

    def test_generic_error_for_unknown_user_and_bad_password(self):
        r1 = self.login(username="nobody")
        r2 = self.login(password="wrong-password-123")
        self.assertContains(r1, LoginForm.GENERIC_ERROR)
        self.assertContains(r2, LoginForm.GENERIC_ERROR)

    def test_session_key_rotated_on_login(self):
        self.client.get(URL)
        self.client.session.save()
        before = self.client.session.session_key
        self.login()
        self.assertNotEqual(before, self.client.session.session_key)   # session fixation defence

    def test_account_locks_after_threshold_and_rejects_correct_password(self):
        for locked in (False, False, True):                                   # the 3rd wrong password locks
            self.login(password="wrong-password-123")
            self.user.refresh_from_db()
            self.assertEqual(self.user.is_locked(), locked)
        resp = self.login()   # correct password while locked
        self.assertContains(resp, "This account is locked for 1 minute because")
        self.assertTrue(SecurityEvent.objects.filter(event_type="account_locked").exists())

    def test_lock_message_same_for_real_and_unknown_username(self):
        seen = {"alice": [], "nobody": []}
        start = timezone.now()
        for username, messages in seen.items():
            for later in (timedelta(0), timedelta(seconds=90)):                 # again when the first lock is over
                with mock.patch("django.utils.timezone.now", return_value=start + later), \
                        mock.patch("accounts.ratelimit.is_rate_limited", return_value=False):
                    for _ in range(4):
                        resp = self.login(username=username, password="wrong-password-123")
                        messages.append(resp.context["form"].non_field_errors()[0])
        self.assertEqual(seen["alice"], seen["nobody"])
        self.assertEqual(seen["alice"][:2], [LoginForm.GENERIC_ERROR] * 2)
        self.assertIn("locked for 1 minute ", seen["alice"][2])                 # said at once, on the 3rd try
        self.assertIn("locked for 2 minutes ", seen["alice"][6])

    def test_wrong_passwords_shown_to_admin_and_user(self):
        for _ in range(3):
            self.login(password="wrong-password-123")
        SecurityEvent.objects.create(event_type="login_failed", username="alice", details={"reason": "bad_password"},
                                     timestamp=timezone.now() - timedelta(hours=25))       # too old to count
        admin = User.objects.create_user("boss", "boss@example.com", STRONG_PASSWORD, role="admin")
        backend = "accounts.backends.LockoutModelBackend"
        self.client.force_login(admin, backend=backend)
        resp = self.client.get(reverse("monitoring:users"))
        self.assertEqual({u.username: u.wrong_24h for u in resp.context["page"]}, {"alice": 3, "boss": 0})
        self.assertContains(resp, "locked</span><br>")
        self.assertEqual(resp.context["page"][0].username, "alice")            # locked first, though "boss" is newer
        resp = self.client.get(reverse("monitoring:dashboard"))
        self.assertEqual([(u.username, u.wrong_24h) for u in resp.context["locked_users"]], [("alice", 3)])
        self.assertContains(resp, 'value="unlock"')
        self.client.post(reverse("monitoring:user_action", args=[self.user.pk]), {"action": "unlock"})
        self.assertContains(self.client.get(reverse("monitoring:dashboard")), "No accounts are locked right now")
        self.assertContains(self.client.get(reverse("monitoring:user_detail", args=[self.user.pk])), "3 in the last 24 hours")
        self.assertNotContains(self.client.get(reverse("accounts:dashboard")), "A wrong password was entered")
        self.client.force_login(self.user, backend=backend)
        self.assertContains(self.client.get(reverse("accounts:dashboard")), "<strong>3 times</strong>")

    def test_lock_expires_and_backoff_grows(self):
        for _ in range(3):
            self.login(password="wrong-password-123")
        self.user.refresh_from_db()
        first = self.user.locked_until - timezone.now()
        self.user.locked_until = timezone.now() - timedelta(seconds=1)
        self.user.save()
        cache.clear()
        for _ in range(3):
            self.login(password="wrong-password-123")
        self.user.refresh_from_db()
        second = self.user.locked_until - timezone.now()
        self.assertAlmostEqual(first.total_seconds(), 60, delta=10)      # 1 minute...
        self.assertAlmostEqual(second.total_seconds(), 120, delta=10)    # ...then 2, 4, 8
        self.user.locked_until = timezone.now() - timedelta(seconds=1)
        self.user.save()
        cache.clear()
        self.assertRedirects(self.login(), reverse("accounts:dashboard"))

    def test_captcha_required_on_every_sign_in(self):
        fields = bot_fields(self.client, solve=False)                    # wrong answer
        resp = self.client.post(URL, {"username": "alice", "password": STRONG_PASSWORD, **fields})
        self.assertEqual(resp.status_code, 200)                           # right password is not enough
        resp = self.client.post(URL, {"username": "alice", "password": STRONG_PASSWORD})   # no CAPTCHA at all
        self.assertEqual(resp.status_code, 200)
        self.assertNotIn("_auth_user_id", self.client.session)

    def test_background_login_for_the_popup(self):
        def post(password=STRONG_PASSWORD, **kwargs):
            data = {"username": "alice", "password": password, **bot_fields(self.client, **kwargs)}
            return self.client.post(URL, data, headers={"X-Requested-With": "fetch"}).json()
        self.assertEqual(post(solve=False), {"captcha_error": "That was not right. Please try again.", "captcha_new": False})       # right password, wrong answer
        self.assertEqual(post("wrong-password-123"), {"error": LoginForm.GENERIC_ERROR, "expired": False})
        self.assertNotIn("_auth_user_id", self.client.session)
        self.assertEqual(post(), {"redirect": reverse("accounts:dashboard")})
        self.assertIn("_auth_user_id", self.client.session)

    def test_background_login_blocks_open_redirect(self):
        data = {"username": "alice", "password": STRONG_PASSWORD, "next": "https://evil.example.com/", **bot_fields(self.client)}
        resp = self.client.post(URL, data, headers={"X-Requested-With": "fetch"})
        self.assertEqual(resp.json(), {"redirect": reverse("accounts:dashboard")})

    def test_wrong_captcha_rejected_and_logged(self):
        self.login(**bot_fields(self.client, solve=False))
        self.assertTrue(SecurityEvent.objects.filter(event_type="captcha_failed").exists())

    def test_login_with_grid_and_slider(self):
        for kind, answer in (("grid", "2,5,8"), ("slider", "140")):
            resp = self.login(**bot_fields(self.client, kind=kind, answer=answer))
            self.assertRedirects(resp, reverse("accounts:dashboard"))
            self.client.post(reverse("accounts:logout"))

    def test_slider_bot_drag_rejected(self):
        fields = bot_fields(self.client, kind="slider", answer="140")
        fields["captcha_telemetry"] = '{"input": "pointer", "duration": 900, "moves": 30, "y_var": 0}'
        self.assertEqual(self.login(**fields).status_code, 200)
        self.assertTrue(SecurityEvent.objects.filter(event_type="captcha_bot_drag").exists())

    def test_captcha_cannot_be_replayed(self):
        fields = bot_fields(self.client)
        self.client.post(URL, {"username": "alice", "password": "wrong-password-123", **fields})
        resp = self.client.post(URL, {"username": "alice", "password": STRONG_PASSWORD, **fields})   # same solved CAPTCHA
        self.assertEqual(resp.status_code, 200)
        self.assertNotIn("_auth_user_id", self.client.session)

    def test_open_redirect_blocked(self):
        resp = self.login(next="https://evil.example.com/")
        self.assertRedirects(resp, reverse("accounts:dashboard"))

    def test_safe_next_followed(self):
        resp = self.login(next=reverse("accounts:change_password"))
        self.assertRedirects(resp, reverse("accounts:change_password"))

    def test_logout_requires_post(self):
        self.login()
        self.assertEqual(self.client.get(reverse("accounts:logout")).status_code, 405)
        self.client.post(reverse("accounts:logout"))
        self.assertEqual(self.client.get(reverse("accounts:dashboard")).status_code, 302)

    def test_login_rate_limited(self):
        # Frozen clock: the limit counts per clock minute, which could otherwise roll over mid-test.
        with mock.patch("accounts.ratelimit.time.time", return_value=1_800_000_000.0):
            for _ in range(10):
                self.client.post(URL, {"username": "x", "password": "y"})
            self.assertEqual(self.client.post(URL, {"username": "x", "password": "y"}).status_code, 429)

    def test_dashboard_requires_login(self):
        resp = self.client.get(reverse("accounts:dashboard"))
        self.assertEqual(resp.status_code, 302)

    def test_idle_timeout_logs_out(self):
        self.login()
        session = self.client.session
        session["last_activity"] -= 16 * 60
        session.save()
        resp = self.client.get(reverse("accounts:dashboard"))
        self.assertRedirects(resp, URL)


# Minimum password age is tested in test_password_policy.py; switched off here
# so these tests can change the password several times in a row.
@override_settings(PASSWORD_MIN_AGE=timedelta(0))
class PasswordChangeTests(TestCase):
    def setUp(self):
        cache.clear()
        self.user = User.objects.create_user("alice", "alice@example.com", STRONG_PASSWORD)
        self.client.force_login(self.user, backend="accounts.backends.LockoutModelBackend")

    def change(self, old, new):
        return self.client.post(reverse("accounts:change_password"),
                                {"old_password": old, "new_password1": new, "new_password2": new})

    def test_change_requires_old_password(self):
        self.change("wrong-old-password", "Another-Strong-Pass-77")
        self.user.refresh_from_db()
        self.assertTrue(self.user.check_password(STRONG_PASSWORD))

    def test_cannot_reuse_current_or_previous_password(self):
        new = "Granite-Willow-Comet-42"
        self.assertRedirects(self.change(STRONG_PASSWORD, new), reverse("accounts:dashboard"))
        resp = self.change(new, STRONG_PASSWORD)   # back to the old one
        self.assertContains(resp, "cannot reuse")
        resp = self.change(new, new)
        self.assertContains(resp, "cannot reuse")

    def test_password_change_invalidates_other_sessions(self):
        other = self.client_class()
        other.force_login(self.user, backend="accounts.backends.LockoutModelBackend")
        self.change(STRONG_PASSWORD, "Granite-Willow-Comet-42")
        self.assertEqual(self.client.get(reverse("accounts:dashboard")).status_code, 200)   # this session kept
        self.assertEqual(other.get(reverse("accounts:dashboard")).status_code, 302)        # other session dropped
