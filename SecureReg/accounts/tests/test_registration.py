from unittest import mock

from django.contrib.auth import get_user_model
from django.core.cache import cache
from django.test import Client, TestCase
from django.urls import reverse

from monitoring.models import BlockedIP, SecurityEvent

from .helpers import STRONG_PASSWORD, bot_fields, emailed_code

User = get_user_model()
URL = reverse("accounts:register")


class RegistrationTests(TestCase):
    def setUp(self):
        cache.clear()

    def post(self, **overrides):
        data = {"username": "alice", "email": "Alice@Example.com",
                "password1": STRONG_PASSWORD, "password2": STRONG_PASSWORD, **bot_fields(self.client)}
        data.update(overrides)
        return self.client.post(URL, data)

    def register(self, **overrides):
        """Fill in the form AND enter the emailed code (the full sign-up)."""
        resp = self.post(**overrides)
        if resp.status_code != 302:
            return resp
        return self.client.post(reverse("accounts:verify_email"), {"code": emailed_code()})

    def test_register_success_hashes_with_peppered_argon2id(self):
        resp = self.post()
        self.assertRedirects(resp, reverse("accounts:verify_email"))
        self.assertFalse(User.objects.exists())                      # not until the email is verified
        resp = self.client.post(reverse("accounts:verify_email"), {"code": emailed_code()})
        self.assertRedirects(resp, reverse("accounts:login"))
        user = User.objects.get(username="alice")
        self.assertTrue(user.password.startswith("argon2_peppered$argon2id$"))
        self.assertNotIn(STRONG_PASSWORD, user.password)
        self.assertEqual(user.email, "alice@example.com")            # normalised
        self.assertEqual(user.password_history.count(), 1)
        self.assertTrue(SecurityEvent.objects.filter(event_type="registration_success").exists())

    def test_common_password_rejected(self):
        resp = self.post(password1="password123456", password2="password123456")
        self.assertEqual(resp.status_code, 200)
        self.assertFalse(User.objects.exists())

    def test_predictable_password_rejected(self):
        for pwd in ("Qwerty123456!", "Summer2024!!!!", "aaaaaaaaaaaaaaaa"):
            self.post(password1=pwd, password2=pwd)
        self.assertFalse(User.objects.exists())

    def test_password_containing_username_rejected(self):
        resp = self.post(username="kettleorbit", password1="KettleOrbit#2", password2="KettleOrbit#2")
        self.assertFalse(User.objects.exists())
        self.assertEqual(resp.status_code, 200)

    def test_short_and_too_long_passwords_rejected(self):
        self.post(password1="Xy7#kq!", password2="Xy7#kq!")
        long_pwd = "Ab1!" * 40
        self.post(password1=long_pwd, password2=long_pwd)
        self.assertFalse(User.objects.exists())

    def test_password_mismatch_rejected(self):
        resp = self.post(password2=STRONG_PASSWORD + "x")
        self.assertContains(resp, "do not match")
        self.assertFalse(User.objects.exists())

    def test_username_case_insensitive_unique(self):
        self.register()
        resp = self.register(username="ALICE", email="other@example.com")
        self.assertContains(resp, "not available")
        self.assertEqual(User.objects.count(), 1)

    def test_email_unique_case_insensitive(self):
        self.register()
        self.register(username="bob", email="ALICE@example.COM")
        self.assertEqual(User.objects.count(), 1)

    def test_invalid_username_characters(self):
        for bad in ("al ice", "<script>", "ab", "x" * 31, "аdmin"):   # last one has a Cyrillic 'а'
            self.post(username=bad)
        self.assertFalse(User.objects.exists())

    def test_wrong_captcha_rejected(self):
        data = bot_fields(self.client, solve=False)
        self.post(**data)
        self.assertFalse(User.objects.exists())
        self.assertTrue(SecurityEvent.objects.filter(event_type="captcha_failed").exists())

    def test_register_with_grid_and_slider(self):
        for n, (kind, answer) in enumerate((("grid", "2,5,8"), ("slider", "140"))):
            fields = bot_fields(self.client, kind=kind, answer=answer)
            self.register(username=f"user{n}", email=f"user{n}@example.com", **fields)
        self.assertEqual(User.objects.count(), 2)

    def test_slider_bot_drag_rejected(self):
        fields = bot_fields(self.client, kind="slider", answer="140")
        fields["captcha_telemetry"] = '{"input": "pointer", "duration": 900, "moves": 30, "y_var": 0}'
        self.post(**fields)
        self.assertFalse(User.objects.exists())
        self.assertTrue(SecurityEvent.objects.filter(event_type="captcha_bot_drag").exists())

    def test_under_three_seconds_rejected(self):
        from django.core import signing
        import time
        from captcha.forms import TIMESTAMP_SALT
        self.post(form_ts=signing.dumps(time.time() - 2.5, salt=TIMESTAMP_SALT))
        self.assertFalse(User.objects.exists())

    def test_captcha_cannot_be_replayed(self):
        fields = bot_fields(self.client)
        self.register(**fields)
        self.register(username="bob", email="bob@example.com", **fields)   # same solved captcha again
        self.assertEqual(User.objects.count(), 1)

    def test_honeypot_blocks_bot_ip(self):
        self.post(website="http://spam.example")
        self.assertFalse(User.objects.exists())
        self.assertTrue(BlockedIP.objects.filter(ip_address="127.0.0.1").exists())
        self.assertEqual(self.client.get(URL).status_code, 403)

    def test_too_fast_submission_rejected(self):
        from django.core import signing
        import time
        from captcha.forms import TIMESTAMP_SALT
        self.post(form_ts=signing.dumps(time.time(), salt=TIMESTAMP_SALT))
        self.assertFalse(User.objects.exists())

    def test_csrf_enforced(self):
        client = Client(enforce_csrf_checks=True)
        resp = client.post(URL, {"username": "alice"})
        self.assertEqual(resp.status_code, 403)
        self.assertTrue(SecurityEvent.objects.filter(event_type="csrf_failure").exists())

    def test_security_headers(self):
        resp = self.client.get(URL)
        self.assertIn("script-src 'self'", resp["Content-Security-Policy"])
        self.assertNotIn("unsafe-inline", resp["Content-Security-Policy"])
        self.assertEqual(resp["X-Frame-Options"], "DENY")
        self.assertEqual(resp["X-Content-Type-Options"], "nosniff")
        self.assertIn("no-store", resp["Cache-Control"])
        self.assertIn("camera=()", resp["Permissions-Policy"])

    def test_no_inline_scripts_or_styles(self):
        html = self.client.get(URL).content.decode()
        self.assertNotIn("<style", html)
        self.assertNotIn(" style=", html)
        self.assertNotIn(" onclick=", html)
        for tag in html.split("<script")[1:]:
            self.assertIn("src=", tag.split(">")[0])   # every script is an external file

    def test_registration_rate_limited(self):
        # Pin the clock: the limiter uses fixed windows, so requests that
        # straddle a window boundary would otherwise make this test flaky.
        with mock.patch("accounts.ratelimit.time.time", return_value=1_800_000_000.0):
            for _ in range(5):
                self.client.post(URL, {"username": "x"})
            self.assertEqual(self.client.post(URL, {"username": "x"}).status_code, 429)

    def test_strength_api(self):
        resp = self.client.post(reverse("password_strength_api"), {"password": "password"},
                                content_type="application/json")
        self.assertLessEqual(resp.json()["score"], 5)
        resp = self.client.post(reverse("password_strength_api"), {"password": STRONG_PASSWORD},
                                content_type="application/json")
        data = resp.json()
        self.assertGreaterEqual(data["score"], 60)
        self.assertTrue(data["checklist"]["strong_enough"])
        self.assertIn("offline_slow", data["crack_times"])
        self.assertEqual(reverse("password_strength_api"), "/api/password-strength/")
        self.assertEqual(self.client.get(reverse("password_strength_api")).status_code, 405)
