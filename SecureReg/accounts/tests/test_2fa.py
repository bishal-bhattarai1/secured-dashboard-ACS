import base64
import time

from cryptography.fernet import InvalidToken
from django.contrib.auth import get_user_model
from django.core.cache import cache
from django.test import TestCase
from django.urls import reverse

from accounts import crypto, totp
from accounts.models import BackupCode

from .helpers import STRONG_PASSWORD, bot_fields

User = get_user_model()


class TOTPAlgorithmTests(TestCase):
    # RFC 6238 Appendix B test vectors (SHA-1, 8 digits).
    SECRET = base64.b32encode(b"12345678901234567890").decode()

    def test_rfc6238_vectors(self):
        vectors = {59: "94287082", 1111111109: "07081804", 1111111111: "14050471",
                   1234567890: "89005924", 2000000000: "69279037"}
        for t, expected in vectors.items():
            self.assertEqual(totp.totp(self.SECRET, now=t, digits=8), expected)

    def test_rfc4226_hotp_vectors(self):
        expected = ["755224", "287082", "359152", "969429", "338314"]
        for counter, code in enumerate(expected):
            self.assertEqual(totp.hotp(self.SECRET, counter), code)

    def test_verify_window_and_replay(self):
        secret = totp.generate_secret()
        now = 1_700_000_000
        code = totp.totp(secret, now=now)
        step = totp.verify(secret, code, now=now)
        self.assertIsNotNone(step)
        self.assertIsNone(totp.verify(secret, code, last_used_step=step, now=now))     # replay
        self.assertIsNotNone(totp.verify(secret, code, now=now + 30))                  # 1 step drift OK
        self.assertIsNone(totp.verify(secret, code, now=now + 120))                    # too old
        self.assertIsNone(totp.verify(secret, "abcdef", now=now))

    def test_secret_is_160_bits(self):
        self.assertEqual(len(totp._decode_secret(totp.generate_secret())), 20)


class EncryptionTests(TestCase):
    def test_fernet_roundtrip(self):
        token = crypto.encrypt("JBSWY3DPEHPK3PXP")
        self.assertNotIn("JBSWY3DPEHPK3PXP", token)
        self.assertEqual(crypto.decrypt(token), "JBSWY3DPEHPK3PXP")

    def test_tampering_detected(self):
        token = bytearray(base64.urlsafe_b64decode(crypto.encrypt("secret")))
        token[-40] ^= 1   # flip one bit of the ciphertext
        with self.assertRaises(InvalidToken):
            crypto.decrypt(base64.urlsafe_b64encode(bytes(token)).decode())

    def test_iv_is_random(self):
        self.assertNotEqual(crypto.encrypt("x"), crypto.encrypt("x"))

    def test_blind_index_deterministic_keyed_and_case_insensitive(self):
        import hashlib
        a = crypto.blind_index("Alice@Example.com ")
        self.assertEqual(a, crypto.blind_index("alice@example.com"))
        self.assertNotEqual(a, crypto.blind_index("bob@example.com"))
        self.assertNotEqual(a, hashlib.sha256(b"alice@example.com").hexdigest())   # keyed, not plain SHA-256


class TwoFactorFlowTests(TestCase):
    def setUp(self):
        cache.clear()
        self.user = User.objects.create_user("alice", "alice@example.com", STRONG_PASSWORD)

    def enable_2fa(self):
        self.client.force_login(self.user, backend="accounts.backends.LockoutModelBackend")
        self.client.get(reverse("accounts:setup_2fa"))
        secret = crypto.decrypt(self.client.session["totp_setup_secret"])
        resp = self.client.post(reverse("accounts:setup_2fa"), {"code": totp.totp(secret)})
        self.assertContains(resp, "shown <strong>only once</strong>", html=False)
        self.client.post(reverse("accounts:logout"))
        self.user.refresh_from_db()
        return secret, resp.context["codes"]

    def password_step(self):
        return self.client.post(reverse("accounts:login"),
                                {"username": "alice", "password": STRONG_PASSWORD, **bot_fields(self.client)})

    def test_setup_stores_encrypted_secret(self):
        secret, codes = self.enable_2fa()
        self.assertTrue(self.user.totp_enabled)
        self.assertNotIn(secret, self.user.totp_secret_encrypted)
        self.assertEqual(BackupCode.objects.filter(user=self.user).count(), 8)
        self.assertNotIn(codes[0], BackupCode.objects.first().code_hash)

    def test_login_requires_second_factor(self):
        secret, _ = self.enable_2fa()
        resp = self.password_step()
        self.assertRedirects(resp, reverse("accounts:verify_2fa"))
        # Not logged in yet:
        self.assertEqual(self.client.get(reverse("accounts:dashboard")).status_code, 302)
        self.password_step()
        # Use the NEXT step's code, since setup already consumed the current step.
        code = totp.totp(secret, now=time.time() + 30)
        resp = self.client.post(reverse("accounts:verify_2fa"), {"code": code})
        self.assertRedirects(resp, reverse("accounts:dashboard"))

    def test_wrong_codes_limited(self):
        self.enable_2fa()
        self.password_step()
        for _ in range(5):
            resp = self.client.post(reverse("accounts:verify_2fa"), {"code": "000000"})
        self.assertRedirects(resp, reverse("accounts:login"))
        self.assertNotIn("pending_2fa", self.client.session)

    def test_backup_code_page_at_sign_in(self):
        _, codes = self.enable_2fa()
        self.password_step()
        url = reverse("accounts:verify_2fa")
        page = self.client.get(url)
        self.assertContains(page, 'inputmode="numeric"')
        self.assertContains(page, f'href="{url}?backup=1"')
        page = self.client.get(url + "?backup=1")
        self.assertNotContains(page, 'inputmode="numeric"')       # backup codes have letters: full keyboard on phones
        self.assertRedirects(self.client.post(url + "?backup=1", {"code": codes[0].upper()}), reverse("accounts:dashboard"))
        page = self.client.get(reverse("accounts:setup_2fa"))
        self.assertContains(page, "7 of 8 left")
        self.assertEqual(page.context["backup_code_pips"], [True] * 7 + [False])

    def test_backup_code_single_use(self):
        _, codes = self.enable_2fa()
        self.password_step()
        resp = self.client.post(reverse("accounts:verify_2fa"), {"code": codes[0]})
        self.assertRedirects(resp, reverse("accounts:dashboard"))
        self.client.post(reverse("accounts:logout"))
        self.password_step()
        resp = self.client.post(reverse("accounts:verify_2fa"), {"code": codes[0]})
        self.assertEqual(resp.status_code, 200)   # rejected second time

    def test_new_backup_codes_replace_old_ones(self):
        secret, old = self.enable_2fa()
        self.client.force_login(self.user, backend="accounts.backends.LockoutModelBackend")
        self.assertContains(self.client.get(reverse("accounts:setup_2fa")), "Show me new backup codes")
        url, code = reverse("accounts:new_backup_codes"), totp.totp(secret, now=time.time() + 30)
        for bad in ({"password": "wrong", "code": code}, {"password": STRONG_PASSWORD, "code": "000000"},
                    {"password": STRONG_PASSWORD, "code": old[0]}):
            self.assertRedirects(self.client.post(url, bad), reverse("accounts:setup_2fa"))
        self.assertEqual(self.client.get(url).status_code, 405)
        resp = self.client.post(url, {"password": STRONG_PASSWORD, "code": code})
        new = resp.context["codes"]
        self.assertContains(resp, new[0])
        self.assertContains(resp, "js/backup_codes.js")
        self.assertEqual(self.user.backup_codes.count(), 8)
        self.assertFalse(BackupCode.consume(self.user, old[0]))
        self.assertTrue(BackupCode.consume(self.user, new[0]))
        # The same app code cannot be used a second time.
        self.assertRedirects(self.client.post(url, {"password": STRONG_PASSWORD, "code": code}), reverse("accounts:setup_2fa"))

    def test_new_backup_codes_need_2fa_on(self):
        self.client.force_login(self.user, backend="accounts.backends.LockoutModelBackend")
        self.client.post(reverse("accounts:new_backup_codes"), {"password": STRONG_PASSWORD, "code": "123456"})
        self.assertFalse(BackupCode.objects.exists())

    def test_verify_page_without_password_step_redirects(self):
        self.assertRedirects(self.client.get(reverse("accounts:verify_2fa")), reverse("accounts:login"))
