import sqlite3

from django.contrib.auth import get_user_model
from django.core.cache import cache
from django.db import IntegrityError, connection, transaction
from django.test import TestCase
from django.urls import reverse

from .helpers import STRONG_PASSWORD, bot_fields

User = get_user_model()


class UserModelTests(TestCase):
    def test_email_encrypted_at_rest(self):
        User.objects.create_user("alice", "Alice@Example.com", STRONG_PASSWORD)
        with connection.cursor() as cur:   # read the RAW row, bypassing the model
            cur.execute("SELECT email_encrypted, email_index FROM accounts_user WHERE username = %s", ["alice"])
            enc, index = cur.fetchone()
        self.assertNotIn("alice", enc.lower())
        self.assertTrue(enc.startswith("gAAAAA"))          # Fernet token
        self.assertEqual(len(index), 64)                   # HMAC-SHA256 hex
        self.assertEqual(User.objects.get(username="alice").email, "alice@example.com")

    def test_no_plaintext_email_column(self):
        with connection.cursor() as cur:
            columns = [c.name for c in connection.introspection.get_table_description(cur, "accounts_user")]
        self.assertNotIn("email", columns)

    def test_email_unique_via_blind_index(self):
        User.objects.create_user("alice", "alice@example.com", STRONG_PASSWORD)
        with self.assertRaises(IntegrityError), transaction.atomic():
            User.objects.create_user("bob", "ALICE@example.com", STRONG_PASSWORD)

    def test_username_unique_case_insensitive_in_db(self):
        User.objects.create_user("alice", "a@example.com", STRONG_PASSWORD)
        with self.assertRaises((IntegrityError, sqlite3.IntegrityError)), transaction.atomic():
            User.objects.create(username="ALICE", email="b@example.com")

    def test_lookup_by_email(self):
        User.objects.create_user("alice", "alice@example.com", STRONG_PASSWORD)
        self.assertTrue(User.objects.email_exists("alice@EXAMPLE.com"))

    def test_roles(self):
        user = User.objects.create_user("alice", "a@example.com", STRONG_PASSWORD)
        self.assertEqual(user.role, "user")
        self.assertFalse(user.is_admin)
        su = User.objects.create_superuser("root", None, STRONG_PASSWORD)
        self.assertEqual(su.role, "admin")
        self.assertTrue(su.is_admin and su.is_staff)
        self.assertEqual(su.email, "")   # superuser without email is allowed

    def test_last_login_ip_recorded(self):
        cache.clear()
        User.objects.create_user("alice", "a@example.com", STRONG_PASSWORD)
        self.client.post(reverse("accounts:login"),
                         {"username": "alice", "password": STRONG_PASSWORD, **bot_fields(self.client)})
        self.assertEqual(User.objects.get(username="alice").last_login_ip, "127.0.0.1")


class AdminFormTests(TestCase):
    def test_admin_sees_email_but_cannot_change_it(self):
        from django.conf import settings
        root = User.objects.create_superuser("root", "root@example.com", STRONG_PASSWORD)
        user = User.objects.create_user("alice", "alice@example.com", STRONG_PASSWORD)
        self.client.force_login(root, backend="accounts.backends.LockoutModelBackend")
        url = f"/{settings.ADMIN_URL}accounts/user/{user.pk}/change/"
        page = self.client.get(url)
        self.assertContains(page, "alice@example.com")   # decrypted for the admin form
        data = {"username": "alice", "email": "New@Example.com", "role": "user", "is_active": "on",
                "first_name": "", "last_name": "", "locked_until_0": "", "locked_until_1": "",
                "date_joined_0": "2026-01-01", "date_joined_1": "00:00:00"}
        resp = self.client.post(url, data)
        self.assertEqual(resp.status_code, 302)                # the rest of the form still saves
        user.refresh_from_db()
        self.assertEqual(user.email, "alice@example.com")        # posted email ignored


class EmailImmutableTests(TestCase):
    def setUp(self):
        self.user = User.objects.create_user("dana", "dana@example.com", "Tr4vel-Kettle-Orbit-91!")

    def test_model_refuses_email_change(self):
        with self.assertRaises(ValueError):
            self.user.email = "other@example.com"
        self.user.email = "DANA@example.com"          # same address (normalised) is fine
        self.user.refresh_from_db()
        self.assertEqual(self.user.email, "dana@example.com")
