from django.conf import settings
from django.contrib.auth import get_user_model
from django.contrib.auth.hashers import check_password, make_password
from django.core.exceptions import ValidationError
from django.test import TestCase, override_settings

import math

from accounts.password_strength import (_band, _match_keyboard, _match_sequences, charset_size, estimate_strength,
                                        load_wordlist)
import hashlib
from unittest import mock

from django.contrib.auth.password_validation import get_default_password_validators, validate_password

from accounts.models import PasswordHistory
from accounts.validators import (BreachedPasswordValidator, CommonPasswordValidator, EntropyStrengthValidator,
                                 MaximumLengthValidator, NoUsernameInPasswordValidator, PasswordHistoryValidator)

User = get_user_model()


class StrengthEstimatorTests(TestCase):
    def setUp(self):
        self.common = load_wordlist(str(settings.COMMON_PASSWORDS_FILE))

    def est(self, pwd, inputs=()):
        return estimate_strength(pwd, self.common, inputs)

    def score(self, pwd, inputs=()):
        return self.est(pwd, inputs)["score"]

    def kinds(self, pwd, inputs=()):
        return [p["kind"] for p in self.est(pwd, inputs)["patterns"]]

    def test_wordlist_loaded_with_ranks(self):
        self.assertGreater(len(self.common), 9000)
        self.assertEqual(self.common["password"], 1)

    def test_naive_entropy_pools(self):
        self.assertEqual(charset_size("abc"), 26)
        self.assertEqual(charset_size("aB3!"), 26 + 26 + 10 + 33)
        self.assertEqual(charset_size("é"), 100)
        self.assertAlmostEqual(self.est("x7#Kq!vR2mP9@wL4")["naive_bits"], round(16 * math.log2(95), 1))

    def test_exact_common_password_capped_at_5_bits(self):
        for pwd in ("password", "123456", "qwerty", "P@ssw0rd", "letmein", "1qaz2wsx"):
            r = self.est(pwd)
            self.assertLessEqual(r["entropy_bits"], 5, pwd)
            self.assertFalse(r["checklist"]["not_common"], pwd)

    def test_decorated_common_word_capped_at_30_bits(self):
        for pwd in ("Password2024!", "P@ssword!!77", "Dragon#1999"):
            r = self.est(pwd)
            self.assertLessEqual(r["entropy_bits"], 30, pwd)
            self.assertFalse(r["checklist"]["not_common"], pwd)

    def test_leetspeak_matches_dictionary(self):
        self.assertIn("dictionary", self.kinds("xQ7!p@ssw0rd"))

    def test_keyboard_walks(self):
        # Matcher level: rows, shifted keys and vertical walks like 1qaz.
        for pwd in ("qwertyui", "asdfghjk", "zaq1@WSX", "1qaz", "poiuytr"):
            self.assertTrue(any(i == 0 and j == len(pwd) for i, j, _, _ in _match_keyboard(pwd)), pwd)
        self.assertFalse(_match_keyboard("Kx9!Rm4#"))
        # End to end: a walk not on the common list is found inside a password.
        self.assertIn("keyboard", self.kinds("Kx9!zaq1@WSXRm4#"))

    def test_sequences(self):
        for pwd in ("abcdef", "123456", "98765", "ZYXW"):
            self.assertTrue(any(i == 0 and j == len(pwd) for i, j, _, _ in _match_sequences(pwd)), pwd)
        self.assertIn("sequence", self.kinds("K!x7lmnopq#Q2"))
        # Greedy choice: "123456" is cheaper as a top-ranked common password than as a sequence.
        self.assertIn("dictionary", self.kinds("K!x7123456Q#m2"))

    def test_repeats(self):
        self.assertIn("repeat", self.kinds("Kx9!aaaaa"))
        self.assertIn("repeat", self.kinds("Kx9!xyzqxyzqxyzq"))

    def test_years_1950_to_2039(self):
        self.assertIn("year", self.kinds("Kq!x1987"))
        self.assertIn("year", self.kinds("Kq!x2039"))
        self.assertNotIn("year", self.kinds("Kq!x1949"))
        self.assertNotIn("year", self.kinds("Kq!x2040"))

    def test_patterns_do_not_overlap(self):
        spans = [(p["start"], p["end"]) for p in self.est("Password2024!qwerty1111abcabc")["patterns"]]
        for (a1, b1), (a2, b2) in zip(spans, spans[1:]):
            self.assertLessEqual(b1, a2)

    def test_patterns_are_penalised(self):
        for pwd in ("qwertyuiop123", "abcdefghijkl", "zzzzzzzzzzzzzzzz", "abcabcabcabc", "Summer2024!!!!"):
            self.assertLess(self.score(pwd), 36, pwd)

    def test_strong_passwords_pass(self):
        for pwd in ("Tr4vel-Kettle-Orbit-91!", "x7#Kq!vR2mP9@wL4", "correct horse battery staple"):
            self.assertGreaterEqual(self.score(pwd), settings.PASSWORD_MIN_SCORE, pwd)

    def test_score_bands(self):
        self.assertEqual(_band(27), 0)
        self.assertEqual(_band(28), 1)
        self.assertEqual(_band(35), 1)
        self.assertEqual(_band(36), 2)
        self.assertEqual(_band(59), 2)
        self.assertEqual(_band(60), 3)
        self.assertEqual(_band(80), 4)
        self.assertEqual(self.est("x7#Kq!vR2mP9@wL4")["label"], "Very strong")

    def test_user_details_penalised(self):
        inputs = ["johnsmith", "john.smith@uni.ac.uk"]
        r = self.est("JohnSmith#4827", inputs)
        self.assertLess(r["score"], self.score("JohnSmith#4827"))
        self.assertFalse(r["checklist"]["no_username"])
        self.assertIn("user_input", self.kinds("JohnSmith#4827", inputs))

    def test_result_shape(self):
        r = self.est("Password2024!")
        self.assertEqual(set(r["crack_times"]), {"online", "offline_slow", "offline_fast"})
        self.assertEqual(set(r["checklist"]), {"length", "upper", "lower", "digit", "symbol",
                                               "not_common", "no_username", "strong_enough"})
        self.assertTrue(r["warnings"])
        self.assertTrue(r["suggestions"])
        self.assertNotIn("Password2024!", str(r))   # the password is never echoed back

    def test_empty_password(self):
        r = self.est("")
        self.assertEqual(r["score"], 0)
        self.assertFalse(any(r["checklist"].values()))

    def test_long_input_is_fast(self):
        import time
        for pwd in ("a1!B" * 32, "a" * 128, "qwertyuiop" * 12 + "qwerty12"):
            start = time.perf_counter()
            estimate_strength(pwd, self.common)
            self.assertLess(time.perf_counter() - start, 0.5)   # no DoS via slow analysis


class ValidatorTests(TestCase):
    STRONG = ["Tr4vel-Kettle-Orbit-91!", "Quiet-Lantern-Mosaic-47", "x7#Kq!vR2mP9@wL4",
              "Pebble_Comet_Harbor_88", "Violet^Anchor^Tundra^3", "Ginger+Falcon+Meadow+6", "Nq8$Lp2!Wz5#Rt"]

    def test_all_registered(self):
        names = {type(v).__name__ for v in get_default_password_validators()}
        self.assertTrue({"MinimumLengthValidator", "MaximumLengthValidator", "EntropyStrengthValidator",
                         "CommonPasswordValidator", "UserAttributeSimilarityValidator",
                         "NoUsernameInPasswordValidator", "PasswordHistoryValidator",
                         "BreachedPasswordValidator", "NumericPasswordValidator"} <= names)
        # Both common-password validators: Django's built-in one AND ours.
        modules = {type(v).__module__ for v in get_default_password_validators()
                   if type(v).__name__ == "CommonPasswordValidator"}
        self.assertEqual(modules, {"django.contrib.auth.password_validation", "accounts.validators"})

    def test_min_and_max_length(self):
        with self.assertRaises(ValidationError):
            validate_password("Xq7!kP2#mZ")          # 10 characters
        with self.assertRaises(ValidationError):
            MaximumLengthValidator(128).validate("a" * 129)
        MaximumLengthValidator(128).validate("a" * 128)

    def test_entropy_strength(self):
        with self.assertRaises(ValidationError) as ctx:
            EntropyStrengthValidator(60).validate("Summer2024!!")
        self.assertIn("too easy to guess", str(ctx.exception))
        self.assertNotIn("/100", str(ctx.exception))   # the raw score means nothing to a visitor
        EntropyStrengthValidator(60).validate("Tr4vel-Kettle-Orbit-91!")

    def test_common_password_including_leetspeak(self):
        v = CommonPasswordValidator()
        for pwd in ("password", "PASSWORD", "P@ssw0rd", "l3tm31n", "qwerty"):
            with self.assertRaises(ValidationError, msg=pwd):
                v.validate(pwd)
        v.validate("Tr4vel-Kettle-Orbit-91!")

    def test_no_username_or_email_in_password(self):
        user = User(username="alice", email="alice.smith@uni.ac.uk")
        v = NoUsernameInPasswordValidator()
        for pwd in ("MyNameIsAlice!42xq", "x9#AL1CE#q7Lp", "Kq!8smithKettle"):
            with self.assertRaises(ValidationError, msg=pwd):
                v.validate(pwd, user)
        v.validate("Tr4vel-Kettle-Orbit-91!", user)
        v.validate("anything", None)

    def test_history_blocks_current_and_last_five(self):
        user = User.objects.create(username="hist", email="hist@example.com")
        passwords = self.STRONG   # 7 passwords, oldest first
        for pwd in passwords:
            previous = user.password
            user.set_password(pwd)
            user.save()
            PasswordHistory.record(user, settings.PASSWORD_HISTORY_COUNT, previous_hash=previous or None)
        self.assertEqual(user.password_history.count(), 6)   # current + 5 previous
        v = PasswordHistoryValidator(5)
        for pwd in passwords[1:]:                               # current + last 5: all blocked
            with self.assertRaises(ValidationError, msg=pwd):
                v.validate(pwd, user)
        v.validate(passwords[0], user)                          # the 6th previous one is allowed again

    def test_history_runs_on_password_change(self):
        user = User.objects.create(username="bob_c", email="bob_c@example.com")
        user.set_password(self.STRONG[0])
        user.save()
        PasswordHistory.record(user, settings.PASSWORD_HISTORY_COUNT)
        with self.assertRaises(ValidationError):
            validate_password(self.STRONG[0], user)
        validate_password(self.STRONG[1], user)


class BreachedPasswordValidatorTests(TestCase):
    PASSWORD = "Tr4vel-Kettle-Orbit-91!"

    def fake_response(self, body):
        resp = mock.MagicMock()
        resp.read.return_value = body.encode()
        resp.__enter__.return_value = resp
        return resp

    @override_settings(HIBP_CHECK_ENABLED=True)
    def test_k_anonymity_only_prefix_sent_and_breach_rejected(self):
        sha1 = hashlib.sha1(self.PASSWORD.encode()).hexdigest().upper()
        body = f"0000000000000000000000000000000000A:0\r\n{sha1[5:]}:42"
        with mock.patch("urllib.request.urlopen", return_value=self.fake_response(body)) as urlopen:
            with self.assertRaises(ValidationError) as ctx:
                BreachedPasswordValidator().validate(self.PASSWORD)
        url = urlopen.call_args[0][0].full_url
        self.assertTrue(url.endswith("/range/" + sha1[:5]))      # only the first 5 hex chars leave the server
        self.assertNotIn(sha1[5:], url)
        self.assertNotIn(self.PASSWORD, url)
        self.assertIn("42", str(ctx.exception))

    @override_settings(HIBP_CHECK_ENABLED=True)
    def test_not_breached_and_padding_ignored(self):
        body = "0000000000000000000000000000000000A:0"
        with mock.patch("urllib.request.urlopen", return_value=self.fake_response(body)):
            BreachedPasswordValidator().validate(self.PASSWORD)

    @override_settings(HIBP_CHECK_ENABLED=True)
    def test_fails_open_with_warning(self):
        with mock.patch("urllib.request.urlopen", side_effect=OSError("network down")):
            with self.assertLogs("security", level="WARNING"):
                BreachedPasswordValidator().validate(self.PASSWORD)

    @override_settings(HIBP_CHECK_ENABLED=False)
    def test_disabled_makes_no_request(self):
        with mock.patch("urllib.request.urlopen") as urlopen:
            BreachedPasswordValidator().validate(self.PASSWORD)
        urlopen.assert_not_called()


class HasherTests(TestCase):
    def test_hash_is_salted(self):
        a, b = make_password("same-password"), make_password("same-password")
        self.assertNotEqual(a, b)
        self.assertTrue(check_password("same-password", a))

    def test_pepper_required_to_verify(self):
        encoded = make_password("Tr4vel-Kettle-Orbit-91!")
        with override_settings(PASSWORD_PEPPER="a-different-pepper"):
            self.assertFalse(check_password("Tr4vel-Kettle-Orbit-91!", encoded))

    def test_legacy_pbkdf2_hash_upgraded_on_login(self):
        user = User.objects.create(username="legacy", email="legacy@example.com",
                                   password=make_password("Tr4vel-Kettle-Orbit-91!", hasher="pbkdf2_sha256"))
        self.assertTrue(user.check_password("Tr4vel-Kettle-Orbit-91!"))
        user.refresh_from_db()
        self.assertTrue(user.password.startswith("argon2_peppered$"))
