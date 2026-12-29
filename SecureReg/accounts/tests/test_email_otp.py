"""Email verification code (OTP) at sign-up."""
import time
from unittest import mock

from django.contrib.auth import get_user_model
from django.core import mail
from django.core.cache import cache
from django.test import TestCase, override_settings
from django.urls import reverse

from accounts import email_otp
from monitoring.models import SecurityEvent

from .helpers import STRONG_PASSWORD, bot_fields, emailed_code, open_invite

User = get_user_model()
SIGNUP = reverse("accounts:signup")
LOGIN = reverse("accounts:login")
REGISTER = reverse("accounts:register")
VERIFY = reverse("accounts:verify_email")
RESEND = reverse("accounts:resend_email_code")


class EmailOTPTests(TestCase):
    def setUp(self):
        cache.clear()

    def start(self, email="Alice@Example.com"):
        open_invite(self.client, email)
        data = {"username": "alice", "password1": STRONG_PASSWORD,
                "password2": STRONG_PASSWORD, **bot_fields(self.client)}
        return self.client.post(SIGNUP, data)

    def wrong_code(self):
        good = emailed_code()
        return "000000" if good != "000000" else "111111"

    def test_code_emailed_to_the_registered_address(self):
        self.assertRedirects(self.start(), VERIFY)
        self.assertEqual(len(mail.outbox), 1)
        msg = mail.outbox[0]
        self.assertEqual(msg.to, ["alice@example.com"])
        self.assertRegex(emailed_code(), r"^\d{6}$")
        self.assertTrue(msg.alternatives)                     # HTML version too
        self.assertTrue(SecurityEvent.objects.filter(event_type="registration_otp_sent").exists())

    def test_nothing_sensitive_in_session_in_clear(self):
        self.start()
        raw = self.client.session[email_otp.SESSION_KEY]
        code = emailed_code()
        for secret in (STRONG_PASSWORD, "alice@example.com", code):
            self.assertNotIn(secret, raw)
        pending = email_otp.load(self.client.session)
        self.assertTrue(pending["password_hash"].startswith("argon2_peppered$"))
        self.assertNotIn(code, str(pending))                  # only an HMAC of the code

    def test_verify_page_masks_email(self):
        self.start()
        resp = self.client.get(VERIFY)
        self.assertContains(resp, "a***e@example.com")
        self.assertNotContains(resp, "alice@example.com")

    def test_correct_code_creates_account(self):
        self.start()
        resp = self.client.post(VERIFY, {"code": emailed_code()})
        self.assertRedirects(resp, LOGIN)
        user = User.objects.get(username="alice")
        self.assertTrue(user.check_password(STRONG_PASSWORD))
        self.assertEqual(user.email, "alice@example.com")
        self.assertTrue(SecurityEvent.objects.filter(event_type="email_verified").exists())
        self.assertIsNone(email_otp.load(self.client.session))   # single use

    def test_code_with_spaces_accepted(self):
        self.start()
        code = emailed_code()
        self.client.post(VERIFY, {"code": f"{code[:3]} {code[3:]}"})
        self.assertTrue(User.objects.filter(username="alice").exists())

    def test_wrong_code_rejected(self):
        self.start()
        resp = self.client.post(VERIFY, {"code": self.wrong_code()})
        self.assertContains(resp, "not correct")
        self.assertContains(resp, "4 attempts left")
        self.assertFalse(User.objects.exists())
        self.assertTrue(SecurityEvent.objects.filter(event_type="email_otp_failed").exists())

    def test_too_many_wrong_codes_cancel_signup(self):
        self.start()
        good, bad = emailed_code(), self.wrong_code()
        for _ in range(5):
            resp = self.client.post(VERIFY, {"code": bad})
        self.assertRedirects(resp, SIGNUP)                    # the invitation itself still works
        self.client.post(VERIFY, {"code": good})              # even the right code is now useless
        self.assertFalse(User.objects.exists())

    def test_code_expires(self):
        self.start()
        code = emailed_code()
        with mock.patch("accounts.email_otp.time.time", return_value=time.time() + 601):
            resp = self.client.post(VERIFY, {"code": code})
        self.assertContains(resp, "expired")
        self.assertFalse(User.objects.exists())

    def test_pending_signup_expires(self):
        self.start()
        with mock.patch("accounts.email_otp.time.time", return_value=time.time() + 31 * 60):
            resp = self.client.get(VERIFY)
        self.assertRedirects(resp, SIGNUP)

    def test_code_bound_to_session(self):
        self.start()
        code = emailed_code()
        self.client.logout()                                  # new session, e.g. another browser
        resp = self.client.post(VERIFY, {"code": code})
        self.assertRedirects(resp, REGISTER)
        self.assertFalse(User.objects.exists())

    def test_verify_without_signup_redirects(self):
        self.assertRedirects(self.client.get(VERIFY), REGISTER)

    def test_resend_cooldown_then_new_code_replaces_old(self):
        self.start()
        first = emailed_code()
        self.client.post(RESEND)
        self.assertEqual(len(mail.outbox), 1)                 # cooldown: nothing sent
        with mock.patch("accounts.email_otp.time.time", return_value=time.time() + 61):
            self.client.post(RESEND)
            self.assertEqual(len(mail.outbox), 2)
            second = emailed_code()
            if first != second:
                self.client.post(VERIFY, {"code": first})     # old code no longer works
                self.assertFalse(User.objects.exists())
            self.client.post(VERIFY, {"code": second})
        self.assertTrue(User.objects.filter(username="alice").exists())

    def test_resend_limited(self):
        self.start()
        now = time.time()
        for i in range(1, 6):
            with mock.patch("accounts.email_otp.time.time", return_value=now + 61 * i):
                self.client.post(RESEND)
        self.assertEqual(len(mail.outbox), 1 + 3)             # first + EMAIL_OTP_MAX_RESENDS

    def test_cancel(self):
        self.start()
        self.client.post(reverse("accounts:cancel_registration"))
        self.assertRedirects(self.client.get(VERIFY), SIGNUP)

    def test_username_taken_while_pending(self):
        self.start()
        User.objects.create_user("ALICE", "someone@example.com", STRONG_PASSWORD)
        resp = self.client.post(VERIFY, {"code": emailed_code()})
        self.assertRedirects(resp, SIGNUP)
        self.assertEqual(User.objects.count(), 1)

    def test_email_failure_is_reported(self):
        with mock.patch("accounts.mailer.send_mail", side_effect=OSError("smtp down")):
            resp = self.start()
        self.assertRedirects(resp, VERIFY, fetch_redirect_response=False)
        self.assertTrue(SecurityEvent.objects.filter(event_type="registration_otp_send_failed").exists())
        page = self.client.get(VERIFY)
        self.assertContains(page, "could not send")
        self.assertNotContains(page, "We sent a")
        self.client.post(RESEND)                              # no cooldown after a failed send
        self.assertEqual(len(mail.outbox), 1)
        self.assertContains(self.client.get(VERIFY), "We sent a")

    def test_verify_rate_limited(self):
        self.start()
        with mock.patch("accounts.ratelimit.time.time", return_value=1_800_000_000.0):
            for _ in range(10):
                self.client.post(VERIFY, {"code": "12"})      # invalid format: no attempt used
            self.assertEqual(self.client.post(VERIFY, {"code": "12"}).status_code, 429)

    def test_csp_safe_page(self):
        self.start()
        html = self.client.get(VERIFY).content.decode()
        self.assertNotIn(" style=", html)
        self.assertNotIn("<style", html)


@override_settings(EMAIL_OTP_LENGTH=6)
class EmailOTPUnitTests(TestCase):
    def test_mask_email(self):
        self.assertEqual(email_otp.mask_email("alice.smith@gmail.com"), "a*********h@gmail.com")
        self.assertEqual(email_otp.mask_email("ab@x.com"), "a*@x.com")

    def test_codes_are_random_six_digits(self):
        codes = {email_otp.generate_code() for _ in range(200)}
        self.assertTrue(all(len(c) == 6 and c.isdigit() for c in codes))
        self.assertGreater(len(codes), 190)
