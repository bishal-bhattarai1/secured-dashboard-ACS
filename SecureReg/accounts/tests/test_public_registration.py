"""Public sign-up (/accounts/register/): open to everyone, but only for normal users."""
from unittest import mock

from django.contrib.auth import get_user_model
from django.core import mail
from django.core.cache import cache
from django.test import TestCase
from django.urls import reverse

from accounts.models import Invitation
from monitoring.models import BlockedIP, SecurityEvent

from .helpers import STRONG_PASSWORD, bot_fields, emailed_code, open_invite

User = get_user_model()
REGISTER = reverse("accounts:register")
VERIFY = reverse("accounts:verify_email")
LOGIN = reverse("accounts:login")


class PublicRegistrationTests(TestCase):
    def setUp(self):
        cache.clear()

    def post(self, solve=True, background=False, **overrides):
        data = {"username": "alice", "email": "Alice@Example.com", "password1": STRONG_PASSWORD,
                "password2": STRONG_PASSWORD, **bot_fields(self.client, solve=solve), **overrides}
        headers = {"X-Requested-With": "fetch"} if background else {}
        return self.client.post(REGISTER, data, headers=headers)

    def test_linked_from_sign_in_page(self):
        self.assertContains(self.client.get(LOGIN), f'href="{REGISTER}"')
        page = self.client.get(REGISTER)
        self.assertContains(page, 'name="email"')
        self.assertContains(page, "captcha-box")
        self.assertContains(page, "js/captcha.js")

    def test_full_flow_creates_normal_user(self):
        self.assertRedirects(self.post(), VERIFY)
        self.assertFalse(User.objects.exists())                       # not until the email is verified
        self.assertEqual(mail.outbox[0].to, ["alice@example.com"])
        self.assertRedirects(self.client.post(VERIFY, {"code": emailed_code()}), LOGIN)
        self.assertNotIn("_auth_user_id", self.client.session)
        user = User.objects.get()
        self.assertEqual((user.role, user.email), ("user", "alice@example.com"))
        self.assertTrue(SecurityEvent.objects.filter(event_type="registration_success").exists())
        self.client.force_login(user)
        self.assertEqual(self.client.get(reverse("monitoring:dashboard")).status_code, 403)

    def test_cannot_register_as_admin(self):
        extra = {"role": "admin", "is_staff": "on", "is_superuser": "on", "invite_id": "1"}
        self.post(**extra)
        self.client.post(VERIFY, {"code": emailed_code(), **extra})
        user = User.objects.get(username="alice")
        self.assertEqual(user.role, "user")
        self.assertFalse(user.is_staff or user.is_superuser or user.is_admin)

    def test_captcha_required(self):
        self.post(solve=False)
        self.post(captcha_key="", captcha_answer="")
        self.assertEqual(len(mail.outbox), 0)
        self.assertRedirects(self.client.get(VERIFY), REGISTER)

    def test_taken_names_not_revealed_without_captcha(self):
        User.objects.create_user("alice", "alice@example.com", STRONG_PASSWORD)
        resp = self.post(solve=False)
        self.assertNotContains(resp, "not available")
        self.assertNotContains(resp, "already exists")
        resp = self.post(username="ALICE")
        self.assertContains(resp, "not available")
        self.assertContains(resp, "already exists")
        self.assertEqual(len(mail.outbox), 0)

    def test_bad_input_rejected(self):
        for bad in ({"email": "not-an-email"}, {"email": ""}, {"username": "a b"},
                    {"password2": "different"}, {"password1": "password123456", "password2": "password123456"}):
            cache.clear()
            self.assertEqual(self.post(**bad).status_code, 200)
        self.assertEqual(len(mail.outbox), 0)

    def test_honeypot_blocks_bot(self):
        self.post(website="spam")
        self.assertTrue(BlockedIP.objects.exists())
        self.assertEqual(len(mail.outbox), 0)

    def test_background_answers(self):
        self.assertIn("captcha_error", self.post(solve=False, background=True).json())
        data = self.post(background=True, email="nope", password2="different").json()
        self.assertEqual(set(data["field_errors"]), {"email", "password2"})
        self.assertEqual(self.post(background=True).json(), {"redirect": VERIFY})

    def test_one_address_cannot_be_flooded(self):
        for i in range(5):
            with mock.patch("accounts.ratelimit.is_rate_limited", return_value=False):   # many clients
                resp = self.post(username=f"user{i}")
        self.assertContains(resp, "Too many codes")
        self.assertEqual(len(mail.outbox), 3)

    def test_rate_limited(self):
        with mock.patch("accounts.ratelimit.time.time", return_value=1_800_000_000.0):
            for _ in range(5):
                self.client.post(REGISTER, {"username": "x"})
            self.assertEqual(self.client.post(REGISTER, {"username": "x"}).status_code, 429)

    def test_open_invitation_is_not_used_up(self):
        open_invite(self.client, "invited@example.com")
        self.post()
        self.client.post(VERIFY, {"code": emailed_code()})
        self.assertEqual(User.objects.get().email, "alice@example.com")
        self.assertEqual(Invitation.objects.get().status, "pending")
