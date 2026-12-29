import html
import json
import re
from datetime import timedelta

from django.conf import settings
from django.contrib.auth import get_user_model
from django.core.cache import cache
from django.test import RequestFactory, TestCase, override_settings
from django.urls import reverse
from django.utils import timezone

from monitoring.audit import log_event
from monitoring.ids import detect_signatures, is_blocked
from monitoring.models import BlockedIP, SecurityEvent
from monitoring.utils import get_client_ip, sanitize_for_log

User = get_user_model()


def req(ip="203.0.113.5", **meta):
    return RequestFactory().get("/accounts/login/", REMOTE_ADDR=ip, **meta)


class IntrusionDetectionTests(TestCase):
    def test_brute_force_blocks_ip(self):
        for _ in range(settings.IDS_BRUTE_FORCE_THRESHOLD):
            log_event(req(), "login_failed", username="alice", severity="warning")
        self.assertTrue(is_blocked("203.0.113.5"))
        self.assertTrue(SecurityEvent.objects.filter(event_type="ids_ip_blocked").exists())

    def test_credential_stuffing_blocks_ip(self):
        for i in range(settings.IDS_STUFFING_USERNAME_THRESHOLD):
            log_event(req(), "login_failed", username=f"user{i}")
        self.assertTrue(is_blocked("203.0.113.5"))
        self.assertIn("stuffing", BlockedIP.objects.get().reason.lower())

    def test_distributed_attack_alerts_once(self):
        for i in range(settings.IDS_DISTRIBUTED_IP_THRESHOLD + 2):
            log_event(req(ip=f"198.51.100.{i}"), "login_failed", username="victim")
        self.assertEqual(SecurityEvent.objects.filter(event_type="ids_distributed_attack").count(), 1)

    def test_blocked_ip_gets_403(self):
        for _ in range(settings.IDS_BRUTE_FORCE_THRESHOLD):
            log_event(req(ip="127.0.0.1"), "login_failed", username="alice")
        self.assertEqual(self.client.get(reverse("accounts:login")).status_code, 403)

    def test_attack_signatures_detected_and_logged(self):
        from django.http import QueryDict
        hits = detect_signatures(QueryDict("q=' OR 1=1 --&x=<script>alert(1)</script>&f=../../etc/passwd"))
        self.assertEqual({h[1] for h in hits}, {"sql_injection", "xss", "path_traversal"})
        self.assertEqual(detect_signatures(QueryDict("password=<script>")), [])   # secrets never scanned
        cache.clear()
        self.client.get(reverse("accounts:login") + "?next=<script>alert(1)</script>")
        self.assertTrue(SecurityEvent.objects.filter(event_type="attack_signature").exists())

    def test_repeated_probing_blocks_ip(self):
        for _ in range(settings.IDS_SIGNATURE_BLOCK_THRESHOLD):
            log_event(req(), "attack_signature", attack="xss")
        self.assertTrue(is_blocked("203.0.113.5"))


class AuditTests(TestCase):
    def test_secrets_redacted_and_log_injection_neutralised(self):
        e = log_event(req(), "test_event", username="bob\n2025-01-01 CRITICAL forged", password="hunter2", note="ok")
        self.assertNotIn("\n", e.username)
        self.assertEqual(e.details["password"], "[REDACTED]")
        self.assertNotIn("hunter2", json.dumps(e.details))

    def test_sanitize(self):
        self.assertEqual(sanitize_for_log("a\r\nb"), "a??b")
        self.assertEqual(len(sanitize_for_log("x" * 1000)), 256)

    def test_spoofed_forwarded_for_ignored_by_default(self):
        self.assertEqual(get_client_ip(req(HTTP_X_FORWARDED_FOR="1.2.3.4")), "203.0.113.5")

    @override_settings(TRUSTED_PROXY_COUNT=1)
    def test_forwarded_for_used_behind_trusted_proxy(self):
        self.assertEqual(get_client_ip(req(HTTP_X_FORWARDED_FOR="6.6.6.6, 1.2.3.4")), "1.2.3.4")


class DashboardAccessTests(TestCase):
    def setUp(self):
        cache.clear()
        self.user = User.objects.create_user("user", "u@example.com", "Tr4vel-Kettle-Orbit-91!")
        self.staff = User.objects.create_user("staff", "s@example.com", "Tr4vel-Kettle-Orbit-91!", role="admin")

    def test_anonymous_redirected(self):
        self.assertEqual(self.client.get(reverse("monitoring:dashboard")).status_code, 302)

    def test_non_staff_forbidden_and_logged(self):
        self.client.force_login(self.user, backend="accounts.backends.LockoutModelBackend")
        self.assertEqual(self.client.get(reverse("monitoring:dashboard")).status_code, 403)
        self.assertEqual(self.client.get(reverse("monitoring:stats_api")).status_code, 403)
        self.assertTrue(SecurityEvent.objects.filter(event_type="unauthorised_dashboard_access").exists())

    def test_staff_sees_dashboard_and_stats(self):
        self.client.force_login(self.staff, backend="accounts.backends.LockoutModelBackend")
        self.assertEqual(self.client.get(reverse("monitoring:dashboard")).status_code, 200)
        data = self.client.get(reverse("monitoring:stats_api")).json()
        self.assertEqual(len(data["labels"]), 24)

    def test_figures_link_to_exactly_their_events(self):
        counts = {"login_success": 4, "login_failed": 3, "registration_success": 2, "account_locked": 1}
        old = timezone.now() - timedelta(hours=25)
        for event_type, n in counts.items():
            severity = "critical" if event_type == "account_locked" else "info"
            for when in [timezone.now()] * n + [old]:                        # the old one must not be listed
                SecurityEvent.objects.create(event_type=event_type, severity=severity, timestamp=when)
        self.client.force_login(self.staff, backend="accounts.backends.LockoutModelBackend")
        page = self.client.get(reverse("monitoring:dashboard"))
        links = re.findall(r'<a class="score" href="([^"]+)"><span[^>]*data-stat="(\w+)">(\d+)<', page.content.decode())
        self.assertEqual(len(links), 6)
        for href, stat, shown in links:
            if stat == "blocked_ips":
                self.assertContains(page, f'id="{href[1:]}"')
                continue
            events = self.client.get(html.unescape(href)).context["page"].paginator
            self.assertEqual(events.count, int(shown), stat)
            self.assertGreater(events.count, 0, stat)

    def test_honeypot_figures_link_to_exactly_their_events(self):
        old = timezone.now() - timedelta(hours=25)
        for event_type, n in {"honeypot_trap_visit": 3, "honeypot_trap_login": 2, "honeypot_triggered": 1}.items():
            for when in [timezone.now()] * n + [old]:
                SecurityEvent.objects.create(event_type=event_type, timestamp=when)
        log_event(None, "login_failed", username="x")                         # not a honeypot hit
        self.client.force_login(self.staff, backend="accounts.backends.LockoutModelBackend")
        page = self.client.get(reverse("monitoring:honeypot")).content.decode()
        links = re.findall(r'<a class="score" href="([^"]+)"><span[^>]*data-stat="(\w+)">(\d+)<', page)
        found = {stat: (int(shown), self.client.get(html.unescape(href)).context["page"].paginator.count)
                 for href, stat, shown in links if stat != "blocked_ips"}
        self.assertEqual(found, {"hp_hits": (6, 6), "hp_logins": (2, 2), "hp_form": (1, 1), "hp_total": (9, 9)})
        self.assertIn(f'href="{reverse("monitoring:dashboard")}#blocked-ips"', page)

    def test_user_figures_link_to_exactly_those_users(self):
        make = User.objects.create_user
        make("boss", "b@example.com", "Tr4vel-Kettle-Orbit-91!", is_superuser=True)        # an admin whatever the role
        make("phone", "p@example.com", "Tr4vel-Kettle-Orbit-91!", totp_enabled=True)
        make("gone", "g@example.com", "Tr4vel-Kettle-Orbit-91!", is_active=False)
        make("shut", "l@example.com", "Tr4vel-Kettle-Orbit-91!", locked_until=timezone.now() + timedelta(minutes=5))
        self.client.force_login(self.staff, backend="accounts.backends.LockoutModelBackend")
        page = self.client.get(reverse("monitoring:users")).content.decode()
        links = re.findall(r'<a class="score" href="([^"]+)"><span[^>]*>(\d+)</span><span[^>]*>([^<]+)<', page)
        found = {label: (int(shown), self.client.get(html.unescape(href)).context["page"].paginator.count)
                 for href, shown, label in links}
        self.assertEqual(found, {"Accounts": (6, 6), "Admins": (2, 2), "With two-factor": (1, 1),
                                 "Locked now": (1, 1), "Deactivated": (1, 1)})

    def test_event_details_are_readable_and_escaped(self):
        log_event(None, "account_locked", username="user", lockout_count=2, reason="<b>x</b>")
        self.client.force_login(self.staff, backend="accounts.backends.LockoutModelBackend")
        page = self.client.get(reverse("monitoring:events"))
        self.assertContains(page, '<span class="muted">Lockout count</span> 2')
        self.assertNotContains(page, "<b>x</b>")
        page = self.client.get(reverse("monitoring:user_detail", args=[self.user.pk]))
        self.assertContains(page, "See their own account and activity")       # not the code name account.view_own

    def test_usernames_in_logs_link_to_the_account(self):
        log_event(None, "honeypot_trap_login", username="USER")               # any case, like sign-in
        log_event(None, "honeypot_trap_login", username="<b>nobody</b>")      # no such account: plain text
        self.client.force_login(self.staff, backend="accounts.backends.LockoutModelBackend")
        url = reverse("monitoring:user_detail", args=[self.user.pk])
        for name in ("events", "dashboard", "honeypot"):
            page = self.client.get(reverse(f"monitoring:{name}"))
            self.assertContains(page, f'<a href="{url}">')
            self.assertNotContains(page, "<b>nobody")
        live = self.client.get(reverse("monitoring:live_api")).json()["events"]
        self.assertEqual({e["username"]: e["user_url"] for e in live if e["type"] == "honeypot_trap_login"},
                         {"USER": url, "<b>nobody</b>": None})

    def test_unblock_is_post_only(self):
        b = BlockedIP.objects.create(ip_address="203.0.113.9", reason="t",
                                     blocked_until="2999-01-01T00:00:00Z")
        self.client.force_login(self.staff, backend="accounts.backends.LockoutModelBackend")
        url = reverse("monitoring:unblock_ip", args=[b.pk])
        self.assertEqual(self.client.get(url).status_code, 405)
        self.client.post(url)
        self.assertFalse(BlockedIP.objects.exists())
