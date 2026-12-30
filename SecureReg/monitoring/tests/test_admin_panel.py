"""Role-based access control, the admin panel and the honeypot."""
from io import StringIO

from django.contrib.auth import get_user_model
from django.core.cache import cache
from django.core.management import call_command
from django.test import TestCase
from django.urls import reverse

from accounts.permissions import has_perm
from monitoring.models import BlockedIP, HoneypotConfig, SecurityEvent
from monitoring.utils import browser_name

User = get_user_model()
PWD = "Tr4vel-Kettle-Orbit-91!"
ADMIN_PAGES = ["monitoring:dashboard", "monitoring:users", "monitoring:events", "monitoring:honeypot",
               "monitoring:stats_api"]


class RBACTests(TestCase):
    def setUp(self):
        cache.clear()
        self.admin = User.objects.create_user("boss", "boss@example.com", PWD, role="admin")
        self.user = User.objects.create_user("normal", "normal@example.com", PWD)

    def test_permission_table(self):
        self.assertTrue(has_perm(self.admin, "users.manage"))
        self.assertTrue(has_perm(self.user, "account.view_own"))
        self.assertFalse(has_perm(self.user, "users.view_all"))
        self.assertFalse(has_perm(self.user, "honeypot.manage"))
        self.user.is_active = False
        self.assertFalse(has_perm(self.user, "account.view_own"))

    def test_normal_user_gets_403_everywhere_and_is_logged(self):
        self.client.force_login(self.user)
        for name in ADMIN_PAGES + ["monitoring:user_detail"]:
            url = reverse(name, args=[self.admin.pk]) if name == "monitoring:user_detail" else reverse(name)
            self.assertEqual(self.client.get(url).status_code, 403, name)
        resp = self.client.post(reverse("monitoring:user_action", args=[self.user.pk]), {"action": "make_admin"})
        self.assertEqual(resp.status_code, 403)
        self.user.refresh_from_db()
        self.assertEqual(self.user.role, "user")                   # no self-promotion
        self.assertGreaterEqual(SecurityEvent.objects.filter(event_type="unauthorised_dashboard_access").count(), 6)

    def test_anonymous_sent_to_login(self):
        for name in ADMIN_PAGES:
            self.assertEqual(self.client.get(reverse(name)).status_code, 302)

    def test_admin_sees_every_page(self):
        self.client.force_login(self.admin)
        for name in ADMIN_PAGES:
            self.assertEqual(self.client.get(reverse(name)).status_code, 200, name)

    def test_nav_link_only_for_admin(self):
        self.client.force_login(self.user)
        self.assertNotContains(self.client.get(reverse("accounts:dashboard")), "Admin panel")
        self.client.force_login(self.admin)
        self.assertContains(self.client.get(reverse("accounts:dashboard")), "Admin panel")


class UserManagementTests(TestCase):
    def setUp(self):
        cache.clear()
        self.admin = User.objects.create_user("boss", "boss@example.com", PWD, role="admin")
        self.user = User.objects.create_user("normal", "Normal@Example.com", PWD)
        self.client.force_login(self.admin)

    def act(self, target, action):
        return self.client.post(reverse("monitoring:user_action", args=[target.pk]), {"action": action})

    def test_users_list_shows_everyone_with_email_but_no_secrets(self):
        html = self.client.get(reverse("monitoring:users")).content.decode()
        self.assertIn("normal@example.com", html)
        self.assertIn("boss", html)
        self.assertNotIn("argon2", html)

    def test_search_by_username_and_exact_email(self):
        resp = self.client.get(reverse("monitoring:users"), {"q": "norm"})
        self.assertContains(resp, "normal@example.com")
        self.assertNotContains(resp, "boss@example.com")
        resp = self.client.get(reverse("monitoring:users"), {"q": "NORMAL@example.com"})
        self.assertContains(resp, "normal@example.com")

    def test_user_detail_is_audited_and_hides_secrets(self):
        resp = self.client.get(reverse("monitoring:user_detail", args=[self.user.pk]))
        self.assertContains(resp, "normal@example.com")
        self.assertNotContains(resp, self.user.password)
        self.assertTrue(SecurityEvent.objects.filter(event_type="admin_viewed_user", details__target="normal").exists())

    def test_promote_and_demote(self):
        self.act(self.user, "make_admin")
        self.user.refresh_from_db()
        self.assertTrue(self.user.is_admin and self.user.is_staff)
        self.act(self.user, "make_user")
        self.user.refresh_from_db()
        self.assertFalse(self.user.is_admin or self.user.is_staff)
        self.assertEqual(SecurityEvent.objects.filter(event_type="admin_user_action").count(), 2)

    def test_cannot_change_own_account(self):
        self.act(self.admin, "make_user")
        self.act(self.admin, "deactivate")
        self.admin.refresh_from_db()
        self.assertTrue(self.admin.is_admin)

    def test_cannot_remove_last_admin(self):
        other = User.objects.create_user("boss2", "b2@example.com", PWD, role="admin")
        self.act(other, "make_user")                                # fine: boss remains
        other.refresh_from_db()
        self.assertEqual(other.role, "user")
        self.admin.role = "user"; self.admin.save()                 # now "other" scenario: only one admin left
        lone = User.objects.create_user("boss3", "b3@example.com", PWD, role="admin")
        root = User.objects.create_superuser("root", "r@example.com", PWD)
        self.client.force_login(root)
        self.act(lone, "make_user")
        lone.refresh_from_db()
        self.assertEqual(lone.role, "user")                         # root still an admin
        self.act(root, "deactivate")                                # self: refused
        root.refresh_from_db()
        self.assertTrue(root.is_active)

    def test_last_admin_protected(self):
        root = User.objects.create_superuser("root", "r@example.com", PWD)
        self.client.force_login(root)
        self.act(self.admin, "deactivate")                           # 2 admins -> allowed
        self.admin.refresh_from_db()
        self.assertFalse(self.admin.is_active)
        helper = User.objects.create_user("helper", "h@example.com", PWD, role="admin")
        self.client.force_login(helper)
        self.act(root, "make_user")                                  # superuser: refused
        root.refresh_from_db()
        self.assertTrue(root.is_admin)

    def test_deactivated_user_signed_out_immediately(self):
        other = self.client_class()
        other.force_login(self.user)
        self.assertEqual(other.get(reverse("accounts:dashboard")).status_code, 200)
        self.act(self.user, "deactivate")
        self.assertEqual(other.get(reverse("accounts:dashboard")).status_code, 302)   # back to login

    def test_unlock_and_reset_2fa(self):
        from django.utils import timezone
        from datetime import timedelta
        self.user.locked_until = timezone.now() + timedelta(hours=1)
        self.user.failed_login_count = 9
        self.user.totp_enabled = True
        self.user.totp_secret_encrypted = "x"
        self.user.save()
        self.act(self.user, "unlock")
        self.act(self.user, "reset_2fa")
        self.user.refresh_from_db()
        self.assertFalse(self.user.is_locked())
        self.assertEqual(self.user.failed_login_count, 0)
        self.assertFalse(self.user.totp_enabled)
        self.assertEqual(self.user.totp_secret_encrypted, "")

    def test_actions_need_post(self):
        resp = self.client.get(reverse("monitoring:user_action", args=[self.user.pk]) + "?action=make_admin")
        self.assertEqual(resp.status_code, 405)

    def delete(self, target, confirm=None):
        return self.client.post(reverse("monitoring:delete_user", args=[target.pk]),
                                {"confirm_username": target.username if confirm is None else confirm})

    def test_delete_user(self):
        SecurityEvent.objects.create(event_type="login_success", username="normal")
        resp = self.delete(self.user)
        self.assertRedirects(resp, reverse("monitoring:users"))
        self.assertFalse(User.objects.filter(pk=self.user.pk).exists())
        # audited, and the user's past events are kept
        self.assertTrue(SecurityEvent.objects.filter(event_type="admin_user_deleted", username="boss",
                                                     details__target="normal").exists())
        self.assertTrue(SecurityEvent.objects.filter(event_type="login_success", username="normal").exists())

    def test_delete_needs_typed_username(self):
        self.delete(self.user, confirm="")
        self.delete(self.user, confirm="NORMAL")
        self.assertTrue(User.objects.filter(pk=self.user.pk).exists())

    def test_delete_refused_for_self_superuser_and_get(self):
        self.delete(self.admin)
        self.assertTrue(User.objects.filter(pk=self.admin.pk).exists())
        root = User.objects.create_superuser("root", "r@example.com", PWD)
        self.delete(root)
        self.assertTrue(User.objects.filter(pk=root.pk).exists())
        resp = self.client.get(reverse("monitoring:delete_user", args=[self.user.pk]))
        self.assertEqual(resp.status_code, 405)

    def test_delete_needs_admin(self):
        self.client.force_login(self.user)
        resp = self.delete(self.admin)
        self.assertEqual(resp.status_code, 403)
        self.assertTrue(User.objects.filter(pk=self.admin.pk).exists())

    def test_delete_page_shows_form_only_for_others(self):
        self.assertContains(self.client.get(reverse("monitoring:user_detail", args=[self.user.pk])),
                            "Delete account permanently")
        self.assertNotContains(self.client.get(reverse("monitoring:user_detail", args=[self.admin.pk])),
                               "Delete account permanently")

    def test_events_filter(self):
        SecurityEvent.objects.create(event_type="login_failed", severity="warning", username="normal",
                                     ip_address="203.0.113.9")
        SecurityEvent.objects.create(event_type="login_success", username="boss", ip_address="198.51.100.1")
        resp = self.client.get(reverse("monitoring:events"), {"type": "login_failed"})
        self.assertContains(resp, "203.0.113.9")
        self.assertNotContains(resp, "198.51.100.1")
        resp = self.client.get(reverse("monitoring:events"), {"q": "198.51"})
        self.assertContains(resp, "198.51.100.1")


class HoneypotTests(TestCase):
    def setUp(self):
        cache.clear()
        self.admin = User.objects.create_user("boss", "boss@example.com", PWD, role="admin")

    def trap_login(self, client=None, path="/admin/"):
        client = client or self.client
        page = client.get(path)
        token = page.context["csrf_token"] if page.context else client.cookies["csrftoken"].value
        return client.post(path, {"username": "root", "password": "hunter2", "csrfmiddlewaretoken": str(token)})

    def test_decoy_page_looks_like_admin_login(self):
        resp = self.client.get("/admin/")
        self.assertContains(resp, "Site administration")
        self.assertNotContains(resp, "SecureReg")
        self.assertTrue(SecurityEvent.objects.filter(event_type="honeypot_trap_visit").exists())
        self.assertFalse(BlockedIP.objects.exists())                 # one visit does not block

    def test_decoy_login_logged_without_password_and_blocks_ip(self):
        resp = self.trap_login()
        self.assertContains(resp, "Please enter the correct username and password")
        ev = SecurityEvent.objects.get(event_type="honeypot_trap_login")
        self.assertEqual(ev.username, "root")
        self.assertNotIn("hunter2", str(ev.details))
        self.assertTrue(BlockedIP.objects.filter(ip_address="127.0.0.1").exists())
        self.assertEqual(self.client.get(reverse("accounts:login")).status_code, 403)

    def test_decoy_post_without_csrf_does_not_block_at_once(self):
        """A forged cross-site POST has no CSRF token: it counts only as a visit."""
        # Stops a malicious site making a VISITOR's browser get blocked.
        from django.test import Client
        resp = Client(enforce_csrf_checks=True).post("/wp-login.php", {"username": "x", "password": "y"})
        self.assertEqual(resp.status_code, 403)
        self.assertFalse(SecurityEvent.objects.filter(event_type="honeypot_trap_login").exists())
        self.assertFalse(BlockedIP.objects.exists())

    def test_repeated_visits_block(self):
        for path in ("/admin/", "/wp-admin/", "/phpmyadmin/"):
            self.client.get(path)
        self.assertTrue(BlockedIP.objects.filter(ip_address="127.0.0.1").exists())

    def test_admin_testing_trap_is_never_blocked(self):
        self.client.force_login(self.admin)
        for _ in range(4):
            self.client.get("/admin/")
        self.trap_login()
        self.assertFalse(BlockedIP.objects.exists())
        self.assertEqual(self.client.get(reverse("monitoring:honeypot")).status_code, 200)

    def test_real_admin_and_site_unaffected(self):
        self.assertNotEqual(self.client.get("/secure-admin/login/").status_code, 403)
        self.assertNotContains(self.client.get("/secure-admin/login/"), "Site administration</div>")
        self.assertEqual(self.client.get("/administrators-guide/").status_code, 404)   # prefix only on "/"
        self.assertFalse(SecurityEvent.objects.filter(event_type="honeypot_trap_visit").exists())

    def test_fake_admin_can_be_switched_off(self):
        HoneypotConfig.objects.update_or_create(pk=1, defaults={"fake_admin_enabled": False})
        self.assertEqual(self.client.get("/admin/").status_code, 404)

    def test_auto_block_can_be_switched_off(self):
        HoneypotConfig.objects.update_or_create(pk=1, defaults={"auto_block_enabled": False})
        self.trap_login()
        self.assertTrue(SecurityEvent.objects.filter(event_type="honeypot_trap_login").exists())
        self.assertFalse(BlockedIP.objects.exists())

    def test_form_trap_can_be_switched_off(self):
        from accounts.tests.helpers import STRONG_PASSWORD, bot_fields, open_invite
        HoneypotConfig.objects.update_or_create(pk=1, defaults={"form_trap_enabled": False})
        open_invite(self.client, "a@example.com")
        data = {"username": "alice", "password1": STRONG_PASSWORD,
                "password2": STRONG_PASSWORD, **bot_fields(self.client), "website": "spam"}
        resp = self.client.post(reverse("accounts:signup"), data)
        self.assertRedirects(resp, reverse("accounts:verify_email"), fetch_redirect_response=False)
        self.assertFalse(BlockedIP.objects.exists())

    def test_admin_changes_settings_and_custom_path(self):
        self.client.force_login(self.admin)
        resp = self.client.post(reverse("monitoring:honeypot"), {
            "form_trap_enabled": "on", "fake_admin_enabled": "on", "auto_block_enabled": "on",
            "block_minutes": "15", "visit_block_threshold": "5", "trap_paths": "/old-admin/\n.env\nadmin/"})
        self.assertRedirects(resp, reverse("monitoring:honeypot"))
        cfg = HoneypotConfig.load()
        self.assertEqual(cfg.block_minutes, 15)
        self.assertEqual(cfg.paths(), ["old-admin", ".env", "admin"])
        self.assertEqual(cfg.updated_by, "boss")
        self.assertTrue(SecurityEvent.objects.filter(event_type="honeypot_settings_changed").exists())
        self.client.logout()
        self.assertContains(self.client.get("/old-admin/"), "Site administration")

    def test_real_paths_cannot_become_traps(self):
        self.client.force_login(self.admin)
        for bad in ("accounts/login/", "secure-admin/", "static", "monitoring", "/", "a b"):
            resp = self.client.post(reverse("monitoring:honeypot"), {
                "fake_admin_enabled": "on", "block_minutes": "60", "visit_block_threshold": "3",
                "trap_paths": f"admin/\n{bad}"})
            self.assertEqual(resp.status_code, 200, bad)               # form re-shown with an error
        self.assertNotIn("accounts", HoneypotConfig.load().trap_paths)

    def test_block_length_follows_settings(self):
        HoneypotConfig.objects.update_or_create(pk=1, defaults={"block_minutes": 5})
        self.trap_login()
        b = BlockedIP.objects.get()
        self.assertAlmostEqual((b.blocked_until - b.blocked_at).total_seconds(), 300, delta=5)

    def test_settings_are_cached_and_refreshed_on_save(self):
        HoneypotConfig.load()
        with self.assertNumQueries(0):                              # no DB hit per request
            HoneypotConfig.load()
        cfg = HoneypotConfig.load()
        cfg.fake_admin_enabled = False
        cfg.save()                                                   # clears the cached copy
        self.assertFalse(HoneypotConfig.load().fake_admin_enabled)
        self.assertEqual(self.client.get("/admin/").status_code, 404)

    def test_trap_matches_sub_paths_only(self):
        self.assertContains(self.client.get("/wp-admin/setup-config.php"), "Site administration")
        self.assertEqual(self.client.get("/wp-adminx/").status_code, 404)
        self.assertIn("no-store", self.client.get("/phpmyadmin/")["Cache-Control"])   # every hit reaches the log

    def test_admin_blocks_trapped_ip_from_list(self):
        SecurityEvent.objects.create(event_type="honeypot_trap_visit", severity="warning", ip_address="203.0.113.9")
        self.client.force_login(self.admin)
        page = self.client.get(reverse("monitoring:honeypot"))
        self.assertContains(page, 'name="ip" value="203.0.113.9"')               # Block button shown
        resp = self.client.post(reverse("monitoring:block_ip"), {"ip": "203.0.113.9", "hours": "168"})
        self.assertRedirects(resp, reverse("monitoring:honeypot"))
        b = BlockedIP.objects.get(ip_address="203.0.113.9")
        self.assertAlmostEqual((b.blocked_until - b.blocked_at).total_seconds(), 7 * 86400, delta=5)
        self.assertTrue(SecurityEvent.objects.filter(event_type="ip_blocked_by_admin", username="boss").exists())
        self.assertContains(self.client.get(reverse("monitoring:honeypot")), "badge-critical\">blocked")
        # every page now refuses that address
        self.assertEqual(self.client.get(reverse("accounts:login"), REMOTE_ADDR="203.0.113.9").status_code, 403)

    def test_manual_block_refuses_own_ip_and_bad_input(self):
        self.client.force_login(self.admin)
        url = reverse("monitoring:block_ip")
        self.client.post(url, {"ip": "127.0.0.1", "hours": "24"})                 # the admin's own address
        self.client.post(url, {"ip": "not-an-ip", "hours": "24"})
        self.client.post(url, {"ip": "203.0.113.9", "hours": "99999"})             # not an offered length
        self.assertFalse(BlockedIP.objects.exists())
        self.assertEqual(self.client.get(url).status_code, 405)                   # POST only

    def test_only_admins_can_block(self):
        user = User.objects.create_user("plain", "plain@example.com", PWD)
        self.client.force_login(user)
        self.assertEqual(self.client.post(reverse("monitoring:block_ip"),
                                          {"ip": "203.0.113.9", "hours": "24"}).status_code, 403)
        self.assertFalse(BlockedIP.objects.exists())

    def test_unblock_command(self):
        self.trap_login()
        call_command("unblock_ip", "127.0.0.1", stdout=StringIO())
        self.assertFalse(BlockedIP.objects.exists())


class LiveFeedTests(TestCase):
    def setUp(self):
        cache.clear()
        self.admin = User.objects.create_user("boss", "boss@example.com", PWD, role="admin")
        self.url = reverse("monitoring:live_api")

    def test_admin_gets_new_events_and_stats(self):
        self.client.force_login(self.admin)
        first = SecurityEvent.objects.create(event_type="login_failed", severity="warning", username="x",
                                             ip_address="203.0.113.1")
        data = self.client.get(self.url, {"after": first.id - 1}).json()
        self.assertEqual(data["events"][0]["label"], "Sign-in failed")
        self.assertEqual(data["last_id"], first.id)
        self.assertIn("logins_failed", data["stats"])
        self.assertEqual(self.client.get(self.url, {"after": first.id}).json()["events"], [])

    def test_honeypot_scope_filters(self):
        self.client.force_login(self.admin)
        SecurityEvent.objects.create(event_type="login_success", username="x")
        SecurityEvent.objects.create(event_type="honeypot_trap_visit", severity="warning")
        types = [e["type"] for e in self.client.get(self.url, {"scope": "honeypot"}).json()["events"]]
        self.assertEqual(types, ["honeypot_trap_visit"])

    def test_normal_user_refused(self):
        self.client.force_login(User.objects.create_user("normal", "n@example.com", PWD))
        self.assertEqual(self.client.get(self.url).status_code, 403)

    def test_polling_does_not_count_as_activity(self):
        import time
        self.client.force_login(self.admin)
        self.client.get(reverse("monitoring:dashboard"))
        session = self.client.session
        session["last_activity"] = int(time.time()) - 600
        session.save()
        self.client.get(self.url, HTTP_X_LIVE_POLL="1")
        self.assertLessEqual(self.client.session["last_activity"], int(time.time()) - 590)
        self.client.get(reverse("monitoring:events"))                # a real click does count
        self.assertGreater(self.client.session["last_activity"], int(time.time()) - 5)

    def test_feed_text_is_escaped_in_page(self):
        SecurityEvent.objects.create(event_type="login_failed", username="<img src=x onerror=alert(1)>")
        self.client.force_login(self.admin)
        html = self.client.get(reverse("monitoring:dashboard")).content.decode()
        self.assertNotIn("<img src=x", html)


class BrowserNameTests(TestCase):
    WIN = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) "
    CHROME = WIN + "AppleWebKit/537.36 (KHTML, like Gecko) Chrome/159.0.0.0 Safari/537.36"
    IPHONE = "Mozilla/5.0 (iPhone; CPU iPhone OS 18_0 like Mac OS X) AppleWebKit/605.1.15 (KHTML, like Gecko) "

    def test_names(self):
        for ua, expected in (
                (self.CHROME, "Chrome 159 on Windows"),
                (self.CHROME + " Edg/159.0.0.0", "Edge 159 on Windows"),
                (self.CHROME + " OPR/120.0.0.0", "Opera 120 on Windows"),
                (self.WIN.replace("x64)", "x64; rv:140.0)") + "Gecko/20100101 Firefox/140.0", "Firefox 140 on Windows"),
                (self.IPHONE + "Version/18.0 Mobile/15E148 Safari/604.1", "Safari 18 on iPhone"),
                (self.IPHONE + "CriOS/140.0.1 Mobile/15E148 Safari/604.1", "Chrome 140 on iPhone"),
                ("Mozilla/5.0 (Linux; Android 10; K) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/140.0.0.0 "
                 "Mobile Safari/537.36", "Chrome 140 on Android"),
                ("curl/8.9.1", "Other"), ("", "")):
            self.assertEqual(browser_name(ua), expected)

    def test_shown_wherever_events_are(self):
        cache.clear()
        admin = User.objects.create_user("boss", "boss@example.com", PWD, role="admin")
        self.client.force_login(admin)
        event = SecurityEvent.objects.create(event_type="login_success", username="boss", user_agent=self.CHROME)
        for url in (reverse("monitoring:events"), reverse("monitoring:dashboard"), reverse("accounts:dashboard"),
                    reverse("monitoring:honeypot"), reverse("monitoring:user_detail", args=[admin.pk])):
            if url == reverse("monitoring:honeypot"):
                SecurityEvent.objects.create(event_type="honeypot_trap_visit", user_agent=self.CHROME)
            self.assertContains(self.client.get(url), "Chrome 159 on Windows", msg_prefix=url)
        data = self.client.get(reverse("monitoring:live_api"), {"after": event.id - 1}).json()
        self.assertIn("Chrome 159 on Windows", [e["browser"] for e in data["events"]])


class PruneEventsTests(TestCase):
    def test_prunes_old_events_but_keeps_recent_and_critical(self):
        from datetime import timedelta
        from io import StringIO

        from django.utils import timezone
        old = timezone.now() - timedelta(days=200)
        SecurityEvent.objects.create(event_type="login_success", timestamp=old)
        SecurityEvent.objects.create(event_type="honeypot_trap_login", severity="critical", timestamp=old)
        SecurityEvent.objects.create(event_type="login_success")
        call_command("prune_events", "--dry-run", stdout=StringIO())
        self.assertEqual(SecurityEvent.objects.count(), 3)                    # dry run deletes nothing
        call_command("prune_events", stdout=StringIO())
        self.assertEqual(sorted(SecurityEvent.objects.values_list("event_type", flat=True)),
                         ["honeypot_trap_login", "login_success"])           # old info gone, critical kept
        with self.assertRaises(Exception):
            call_command("prune_events", "--days", "1", stdout=StringIO())   # refuses to wipe the trail
