"""Emailed code in place of a forgotten current password (accounts/password_code.py)."""
import time
from datetime import timedelta
from unittest import mock

from django.contrib.auth import get_user_model
from django.core import mail
from django.core.cache import cache
from django.test import TestCase, override_settings
from django.urls import reverse
from django.utils import timezone

from accounts import password_code
from monitoring.models import SecurityEvent

from .helpers import STRONG_PASSWORD, emailed_code

User = get_user_model()
CHANGE = reverse("accounts:change_password")
SEND = reverse("accounts:send_password_code")
DASHBOARD = reverse("accounts:dashboard")
BACKEND = "accounts.backends.LockoutModelBackend"
NEW = "Granite-Willow-Comet-42"


@override_settings(PASSWORD_MIN_AGE=timedelta(0))
class PasswordCodeTests(TestCase):
    def setUp(self):
        cache.clear()
        self.user = User.objects.create_user("alice", "alice@example.com", STRONG_PASSWORD)
        self.client.force_login(self.user, backend=BACKEND)

    def change(self, old, new=NEW, client=None):
        return (client or self.client).post(CHANGE, {"old_password": old, "new_password1": new, "new_password2": new})

    def password_is(self, password):
        self.user.refresh_from_db()
        return self.user.check_password(password)

    @staticmethod
    def wrong(code):
        return "000000" if code != "000000" else "111111"

    def test_code_goes_to_registered_address_and_page_masks_it(self):
        self.client.post(SEND, {"email": "attacker@evil.example"})   # a posted address is ignored
        self.assertEqual([m.to for m in mail.outbox], [["alice@example.com"]])
        self.assertNotIn(emailed_code(), mail.outbox[0].subject)
        self.assertTrue(mail.outbox[0].alternatives)
        page = self.client.get(CHANGE)
        self.assertContains(page, "a***e@example.com")
        self.assertNotContains(page, "alice@example.com")
        self.assertContains(page, "Code from the email")
        self.assertContains(self.client.get(CHANGE + "?use=password"), "Current password")
        self.assertTrue(SecurityEvent.objects.filter(event_type="password_code_sent").exists())

    def test_code_replaces_current_password(self):
        self.client.post(SEND)
        other = self.client_class()
        other.force_login(self.user, backend=BACKEND)
        code = emailed_code()
        self.assertRedirects(self.change(f"{code[:3]} {code[3:]}"), DASHBOARD)
        self.assertTrue(self.password_is(NEW))
        self.assertEqual(other.get(DASHBOARD).status_code, 302)      # other sessions signed out
        event = SecurityEvent.objects.get(event_type="password_changed")
        self.assertEqual(event.details["method"], "email_code")

    def test_current_password_still_works_after_asking_for_a_code(self):
        self.client.post(SEND)
        self.assertRedirects(self.change(STRONG_PASSWORD), DASHBOARD)
        self.assertIsNone(password_code.load(self.client.session, self.user))   # unused code is dropped

    def test_code_is_single_use(self):
        self.client.post(SEND)
        code = emailed_code()
        self.change(code)
        self.change(code, "Another-Orchid-Lantern-58")
        self.assertTrue(self.password_is(NEW))

    def test_rejected_new_password_does_not_use_up_the_code(self):
        self.client.post(SEND)
        code = emailed_code()
        self.assertEqual(self.change(code, "short").status_code, 200)
        self.assertContains(self.change(code, STRONG_PASSWORD), "cannot reuse")   # history rule still applies
        self.assertRedirects(self.change(code), DASHBOARD)

    def test_wrong_codes_burn_the_code(self):
        self.client.post(SEND)
        code = emailed_code()
        for _ in range(5):
            self.assertContains(self.change(self.wrong(code)), "wrong or no longer works")
        cache.clear()                                                  # not the rate limit: the code itself is dead
        self.change(code)
        self.assertTrue(self.password_is(STRONG_PASSWORD))

    def test_page_never_echoes_a_typed_password(self):
        self.client.post(SEND)
        self.assertNotContains(self.change(STRONG_PASSWORD, "short"), STRONG_PASSWORD)
        code = emailed_code()
        self.assertContains(self.change(code, "short"), f'value="{code}"')   # a valid code need not be retyped

    def test_code_expires(self):
        self.client.post(SEND)
        with mock.patch("accounts.password_code.time.time", return_value=time.time() + 601):
            self.change(emailed_code())
        self.assertTrue(self.password_is(STRONG_PASSWORD))

    def test_no_code_requested(self):
        self.change("123456")
        self.assertTrue(self.password_is(STRONG_PASSWORD))

    def test_code_only_works_in_the_session_and_account_that_asked(self):
        self.client.post(SEND)
        code = emailed_code()
        other = self.client_class()
        other.force_login(self.user, backend=BACKEND)
        self.change(code, client=other)
        self.assertTrue(self.password_is(STRONG_PASSWORD))
        bob = User.objects.create_user("bob", "bob@example.com", STRONG_PASSWORD)
        self.assertFalse(password_code.check(self.client.session, bob, code))

    def test_code_not_stored_in_clear(self):
        self.client.post(SEND)
        self.assertNotIn(emailed_code(), self.client.session[password_code.SESSION_KEY]["code_hash"])
        self.assertNotIn("code", self.client.session[password_code.SESSION_KEY])

    def test_cooldown_then_new_code_replaces_old(self):
        self.client.post(SEND)
        first = emailed_code()
        self.client.post(SEND)
        self.assertEqual(len(mail.outbox), 1)
        with mock.patch("accounts.password_code.time.time", return_value=time.time() + 61):
            self.client.post(SEND)
            self.assertEqual(len(mail.outbox), 2)
            if first != emailed_code():
                self.change(first)
                self.assertTrue(self.password_is(STRONG_PASSWORD))
            self.assertRedirects(self.change(emailed_code()), DASHBOARD)

    def test_send_limit_is_per_account_across_sessions(self):
        for _ in range(5):
            client = self.client_class()
            client.force_login(self.user, backend=BACKEND)
            client.post(SEND)
        self.assertEqual(len(mail.outbox), 3)
        self.assertTrue(SecurityEvent.objects.filter(event_type="password_code_limit").exists())

    def test_send_failure_is_reported_and_leaves_no_code(self):
        with mock.patch("accounts.mailer.send_mail", side_effect=OSError("smtp down")):
            resp = self.client.post(SEND, follow=True)
        self.assertContains(resp, "could not send the email")
        self.assertIsNone(password_code.load(self.client.session, self.user))

    def test_needs_sign_in_and_post(self):
        self.assertEqual(self.client.get(SEND).status_code, 405)
        self.client.logout()
        self.assertEqual(self.client.post(SEND).status_code, 302)
        self.assertEqual(len(mail.outbox), 0)

    def test_account_without_email(self):
        root = User.objects.create_superuser("root", None, STRONG_PASSWORD)
        self.client.force_login(root, backend=BACKEND)
        self.assertNotContains(self.client.get(CHANGE), "Email me a code")
        self.assertContains(self.client.post(SEND, follow=True), "no email address")

    def test_works_when_password_has_expired(self):
        User.objects.filter(pk=self.user.pk).update(password_changed_at=timezone.now() - timedelta(days=91))
        self.client.post(SEND)
        self.assertEqual(len(mail.outbox), 1)
        self.assertRedirects(self.change(emailed_code()), DASHBOARD)

    @override_settings(PASSWORD_MIN_AGE=timedelta(hours=24))
    def test_minimum_age_skipped_with_a_code(self):
        self.client.post(SEND)
        self.assertEqual(len(mail.outbox), 1)
        self.assertRedirects(self.change(emailed_code()), DASHBOARD)
        self.assertTrue(self.password_is(NEW))

    @override_settings(PASSWORD_MIN_AGE=timedelta(hours=24))
    def test_minimum_age_still_applies_without_a_correct_code(self):
        self.client.post(SEND)
        self.assertContains(self.change(STRONG_PASSWORD), "changed your password recently")
        self.assertContains(self.change(self.wrong(emailed_code())), "changed your password recently")
        self.assertTrue(self.password_is(STRONG_PASSWORD))
