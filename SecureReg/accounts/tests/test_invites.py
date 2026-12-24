"""Sign-up by admin invitation only, and admin-only visibility of honeypot records."""
import re
from datetime import timedelta
from unittest import mock

from django.contrib.auth import get_user_model
from django.core import mail
from django.core.cache import cache
from django.test import TestCase
from django.urls import NoReverseMatch, reverse
from django.utils import timezone

from accounts.models import Invitation
from monitoring.audit import log_event
from monitoring.models import SecurityEvent

from .helpers import STRONG_PASSWORD, bot_fields, emailed_code, open_invite

User = get_user_model()
INVITE_PAGE = reverse("monitoring:invitations")
SIGNUP = reverse("accounts:signup")
VERIFY = reverse("accounts:verify_email")
LOGIN = reverse("accounts:login")


def link_from_email(index=-1):
    return re.search(r"https?://\S+/accounts/invite/[^/\s]+/", mail.outbox[index].body).group(0)


class InvitationFlowTests(TestCase):
    def setUp(self):
        cache.clear()
        self.admin = User.objects.create_user("boss", "boss@example.com", STRONG_PASSWORD, role="admin")
        self.user = User.objects.create_user("normal", "normal@example.com", STRONG_PASSWORD)

    def invite(self, email="New.Person@Gmail.com"):
        self.client.force_login(self.admin)
        resp = self.client.post(INVITE_PAGE, {"email": email})
        self.client.post(reverse("accounts:logout"))
        return resp

    def fill_signup(self, username="newbie", **extra):
        data = {"username": username, "password1": STRONG_PASSWORD, "password2": STRONG_PASSWORD,
                **bot_fields(self.client), **extra}
        return self.client.post(SIGNUP, data)

    # ------------------------------------------------------- no public sign-up
    def test_no_public_registration(self):
        with self.assertRaises(NoReverseMatch):
            reverse("accounts:register")
        self.assertEqual(self.client.get("/accounts/register/").status_code, 404)
        self.assertRedirects(self.client.get(SIGNUP), LOGIN)          # no invitation in this browser
        self.assertNotContains(self.client.get(LOGIN), "Create an account")

    def test_only_admin_can_invite(self):
        self.client.force_login(self.user)
        self.assertEqual(self.client.post(INVITE_PAGE, {"email": "x@gmail.com"}).status_code, 403)
        self.client.logout()
        self.assertRedirects(self.client.post(INVITE_PAGE, {"email": "x@gmail.com"}),
                             f"{LOGIN}?next={INVITE_PAGE}", fetch_redirect_response=False)
        self.assertFalse(Invitation.objects.exists())
        self.assertEqual(len(mail.outbox), 0)

    # -------------------------------------------------------------- full flow
    def test_full_flow_invite_link_password_code_then_sign_in(self):
        self.assertRedirects(self.invite(), INVITE_PAGE, fetch_redirect_response=False)
        self.assertEqual(mail.outbox[0].to, ["new.person@gmail.com"])
        self.assertTrue(mail.outbox[0].alternatives)                 # HTML version too
        link = link_from_email()

        resp = self.client.get(link)
        # A page on our own site, not a redirect: a redirect after a click in the mail site would
        # lose the SameSite=Strict session cookie. It moves on to the form without the token.
        self.assertEqual(resp.status_code, 200)
        self.assertContains(resp, f'<meta http-equiv="refresh" content="0;url={SIGNUP}">', html=False)
        self.assertContains(resp, f'href="{SIGNUP}"')
        page = self.client.get(SIGNUP)
        self.assertContains(page, "new.person@gmail.com")
        self.assertNotContains(page, 'name="email"')                  # email cannot be changed
        self.assertContains(page, 'id="id_email" class="input-locked" value="new.person@gmail.com" disabled')
        self.assertNotContains(page, "captcha-box")                   # no CAPTCHA on sign-up

        self.assertRedirects(self.fill_signup(), VERIFY)
        self.assertEqual(mail.outbox[-1].to, ["new.person@gmail.com"])  # the code goes to the same address
        self.assertFalse(User.objects.filter(username="newbie").exists())

        resp = self.client.post(VERIFY, {"code": emailed_code()})
        self.assertRedirects(resp, LOGIN)                             # sent to sign-in, not logged in
        self.assertNotIn("_auth_user_id", self.client.session)
        user = User.objects.get(username="newbie")
        self.assertEqual(user.email, "new.person@gmail.com")

        # Sign-in: CAPTCHA required, no email code.
        sent = len(mail.outbox)
        self.assertContains(self.client.get(LOGIN), "captcha-box")
        resp = self.client.post(LOGIN, {"username": "newbie", "password": STRONG_PASSWORD,
                                        **bot_fields(self.client)})
        self.assertRedirects(resp, reverse("accounts:dashboard"))
        self.assertEqual(len(mail.outbox), sent)
        invitation = Invitation.objects.get()
        self.assertEqual(invitation.status, "used")
        self.assertEqual(invitation.used_by, "newbie")

    def test_submitted_email_is_ignored(self):
        open_invite(self.client, "invited@gmail.com")
        self.fill_signup(email="attacker@evil.example")
        self.client.post(VERIFY, {"code": emailed_code()})
        self.assertEqual(User.objects.get(username="newbie").email, "invited@gmail.com")
        self.assertEqual(mail.outbox[-1].to, ["invited@gmail.com"])

    # ------------------------------------------------------- link protection
    def test_link_is_single_use(self):
        _, token = open_invite(self.client, "once@gmail.com")
        self.fill_signup()
        self.client.post(VERIFY, {"code": emailed_code()})
        resp = self.client.get(reverse("accounts:invite_link", args=[token]))
        self.assertRedirects(resp, LOGIN)
        self.assertTrue(SecurityEvent.objects.filter(event_type="invite_invalid").exists())

    def test_link_expires(self):
        invitation, token = Invitation.create_for("late@gmail.com", self.admin, 48)
        Invitation.objects.filter(pk=invitation.pk).update(expires_at=timezone.now() - timedelta(seconds=1))
        self.assertRedirects(self.client.get(reverse("accounts:invite_link", args=[token])), LOGIN)
        self.assertRedirects(self.client.get(SIGNUP), LOGIN)

    def test_wrong_token_rejected(self):
        Invitation.create_for("x@gmail.com", self.admin, 48)
        self.assertRedirects(self.client.get(reverse("accounts:invite_link", args=["not-a-real-token"])), LOGIN)

    def test_new_invite_replaces_old_link(self):
        _, old = Invitation.create_for("x@gmail.com", self.admin, 48)
        Invitation.create_for("X@gmail.com", self.admin, 48)
        self.assertEqual(Invitation.objects.count(), 1)
        self.assertRedirects(self.client.get(reverse("accounts:invite_link", args=[old])), LOGIN)

    def test_revoked_while_code_pending(self):
        invitation, _ = open_invite(self.client, "revoked@gmail.com")
        self.fill_signup()
        code = emailed_code()
        invitation.delete()                                          # admin pressed Revoke
        self.assertRedirects(self.client.post(VERIFY, {"code": code}), LOGIN)
        self.assertFalse(User.objects.filter(username="newbie").exists())

    def test_revoke_from_admin_panel(self):
        invitation, token = Invitation.create_for("r@gmail.com", self.admin, 48)
        self.client.force_login(self.admin)
        self.client.post(reverse("monitoring:revoke_invite", args=[invitation.pk]))
        self.assertFalse(Invitation.objects.exists())
        self.client.post(reverse("accounts:logout"))
        self.assertRedirects(self.client.get(reverse("accounts:invite_link", args=[token])), LOGIN)

    def test_cannot_invite_existing_account(self):
        self.client.force_login(self.admin)
        resp = self.client.post(INVITE_PAGE, {"email": "NORMAL@example.com"})
        self.assertContains(resp, "already exists")
        self.assertEqual(len(mail.outbox), 0)

    def test_failed_email_leaves_no_valid_link(self):
        self.client.force_login(self.admin)
        with mock.patch("accounts.invites.send_mail", side_effect=OSError("smtp down")):
            self.client.post(INVITE_PAGE, {"email": "x@gmail.com"})
        self.assertFalse(Invitation.objects.exists())
        self.assertTrue(SecurityEvent.objects.filter(event_type="invite_send_failed").exists())

    # ------------------------------------------------------ secrets at rest
    def test_token_and_email_not_stored_in_clear(self):
        self.invite("secret.person@gmail.com")
        token = link_from_email().rstrip("/").rsplit("/", 1)[-1]
        invitation = Invitation.objects.get()
        self.assertNotEqual(invitation.token_hash, token)
        self.assertNotIn("secret.person", invitation.email_encrypted)
        self.client.get(link_from_email())
        for e in SecurityEvent.objects.all():                        # never in the audit log either
            self.assertNotIn(token, e.path + str(e.details))
        self.assertTrue(SecurityEvent.objects.filter(path="/accounts/invite/[REDACTED]/").exists())

    def test_admin_page_lists_invitations(self):
        Invitation.create_for("listed@gmail.com", self.admin, 48)
        self.client.force_login(self.admin)
        resp = self.client.get(INVITE_PAGE)
        self.assertContains(resp, "listed@gmail.com")
        self.assertContains(resp, "waiting")


class HoneypotVisibilityTests(TestCase):
    def setUp(self):
        cache.clear()
        self.user = User.objects.create_user("normal", "normal@example.com", STRONG_PASSWORD)

    def test_user_dashboard_hides_honeypot_records(self):
        # An attacker types this user's name into a decoy admin login...
        log_event(None, "honeypot_trap_login", username="normal", severity="critical")
        log_event(None, "login_success", username="normal")
        self.client.force_login(self.user)
        resp = self.client.get(reverse("accounts:dashboard"))
        self.assertContains(resp, "Signed in")
        self.assertNotContains(resp, "decoy")
        self.assertNotContains(resp, "honeypot")

    def test_honeypot_pages_admin_only(self):
        self.client.force_login(self.user)
        self.assertEqual(self.client.get(reverse("monitoring:honeypot")).status_code, 403)
        resp = self.client.get(reverse("monitoring:live_api") + "?scope=honeypot")
        self.assertEqual(resp.status_code, 403)
