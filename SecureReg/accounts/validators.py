"""
accounts/validators.py - custom password validators that EXTEND Django's
built-in ones (MinimumLength, CommonPassword, UserAttributeSimilarity and
Numeric are configured in settings.AUTH_PASSWORD_VALIDATORS).

Custom validators here:
    MaximumLengthValidator         128-character cap (hash-DoS)
    EntropyStrengthValidator       score >= 60 from password_strength.py
    CommonPasswordValidator        our 10k list, also after undoing leetspeak
    NoUsernameInPasswordValidator  username / email (or its parts) inside the password
    PasswordHistoryValidator       current password + last 5
    BreachedPasswordValidator      Have I Been Pwned, k-anonymity

Each class follows Django's validator interface: validate(password, user)
raises ValidationError; get_help_text() describes the rule. They therefore run
automatically everywhere Django validates passwords: registration, password
change, the admin and `manage.py createsuperuser`.
"""
import hashlib
import logging
import re
import urllib.request

from django.conf import settings
from django.contrib.auth.hashers import check_password
from django.core.exceptions import ValidationError

from .password_strength import LEET_MAPS, estimate_strength, load_wordlist

security_log = logging.getLogger("security")


class MaximumLengthValidator:
    """
    SECURITY: an upper bound stops attackers submitting megabyte-long
    passwords to burn server CPU in the hash function (hash-DoS). 128 is far
    more than any passphrase needs (NIST requires allowing at least 64).
    """

    def __init__(self, max_length=128):
        self.max_length = max_length

    def validate(self, password, user=None):
        if len(password) > self.max_length:
            raise ValidationError(f"Password must be at most {self.max_length} characters.",
                                  code="password_too_long")

    def get_help_text(self):
        return f"Your password must be at most {self.max_length} characters."


def _variants(password):
    """The password lower-cased, plus its leetspeak-decoded forms ("P@ssw0rd" -> "password")."""
    lower = password.lower()
    return {lower, *(lower.translate(m) for m in LEET_MAPS)}


class EntropyStrengthValidator:
    """
    SECURITY: rejects passwords that pass simple rules but follow guessable
    patterns ("Summer2024!!!!", "Qwerty123456"). The score (0-100) is the
    effective entropy in bits from the zxcvbn-style estimator in
    password_strength.py; 60 = the start of the "Strong" band.
    """

    def __init__(self, min_score=60):
        self.min_score = min_score   # 0-100, i.e. effective bits of entropy

    def validate(self, password, user=None):
        user_inputs = [getattr(user, "username", ""), getattr(user, "email", "")] if user else []
        result = estimate_strength(password, load_wordlist(str(settings.COMMON_PASSWORDS_FILE)), user_inputs,
                                   min_score=self.min_score)
        if result["score"] < self.min_score:
            tips = " ".join(result["warnings"][:2] + result["suggestions"][-1:])
            raise ValidationError(
                f"Password is too predictable: {result['label']}, score {result['score']}/100 "
                f"(at least {self.min_score} needed). {tips}",
                code="password_too_weak")

    def get_help_text(self):
        return (f"Your password must score at least {self.min_score}/100 - no predictable patterns "
                "(common words, keyboard walks, sequences, repeats, dates).")


class CommonPasswordValidator:
    """
    SECURITY: blocks the 10,000 most common passwords (data/common_passwords.txt,
    SecLists). Stronger than Django's built-in CommonPasswordValidator, which
    also runs: this one decodes leetspeak first, so "P@ssw0rd" and "l3tm31n"
    are caught too, and it ignores surrounding whitespace.
    """

    def __init__(self, password_list_path=None):
        self.password_list_path = str(password_list_path or settings.COMMON_PASSWORDS_FILE)

    def validate(self, password, user=None):
        common = load_wordlist(self.password_list_path)
        if any(v.strip() in common for v in _variants(password)):
            raise ValidationError("This password (or a letter-swapped version of it) is on the list of "
                                  "the 10,000 most common passwords.", code="password_too_common")

    def get_help_text(self):
        return "Your password must not be a common password, even with letters swapped for symbols."


class NoUsernameInPasswordValidator:
    """
    SECURITY: Django's UserAttributeSimilarityValidator only catches passwords
    that are SIMILAR overall ("alice2024" vs "alice"). It misses a short
    username hidden inside a long password ("MyNameIsAlice!42"). The username
    is the attacker's first guess, so it is blocked anywhere in the password,
    case-insensitively and after undoing leetspeak. The email address and its
    parts ("alice.smith@uni.ac.uk" -> "alice", "smith") are checked too.
    """

    def __init__(self, min_part_length=3):
        self.min_part_length = min_part_length

    def _parts(self, user):
        parts = set()
        for value in (getattr(user, "username", ""), getattr(user, "email", "")):
            value = (value or "").lower()
            if not value:
                continue
            parts.add(value)
            local = value.split("@")[0]
            parts.add(local)
            parts.update(re.split(r"[._+\-]", local))
        return {p for p in parts if len(p) >= self.min_part_length}

    def validate(self, password, user=None):
        if user is None:
            return
        variants = _variants(password)
        if any(part in v for part in self._parts(user) for v in variants):
            raise ValidationError("Your password must not contain your username or email address.",
                                  code="password_contains_username")

    def get_help_text(self):
        return "Your password must not contain your username or email address."


class PasswordHistoryValidator:
    """
    SECURITY: stops users rotating back to an old password, which may be the
    very one that was compromised. Blocks the CURRENT password and the last
    `history_count` before it. Compares against stored HASHES (salted, so
    every candidate needs a full Argon2 check - at most 6 of them).

    PasswordHistory rows are newest first and the newest row is the current
    password, so current + 5 previous = the first 6 rows.
    """

    def __init__(self, history_count=5):
        self.history_count = history_count

    def validate(self, password, user=None):
        if user is None or not getattr(user, "pk", None):
            return   # new user - no history yet
        hashes = [user.password] if user.password else []
        history = user.password_history.values_list("password_hash", flat=True)[: self.history_count + 1]
        hashes += [h for h in history if h not in hashes]
        for h in hashes:
            if check_password(password, h):
                raise ValidationError(f"You cannot reuse your current password or any of your last "
                                      f"{self.history_count} passwords.", code="password_reused")

    def get_help_text(self):
        return f"Your password must differ from your current password and your last {self.history_count} passwords."


class BreachedPasswordValidator:
    """
    Optional check against the Have I Been Pwned database of 800M+ breached
    passwords (enable with HIBP_CHECK_ENABLED=1 in .env).

    SECURITY - k-ANONYMITY: only the first 5 hex characters of the password's
    SHA-1 are sent. The API returns ~800 hash suffixes sharing that prefix
    and the comparison happens locally, so neither the password nor its full
    hash ever leaves the server.
    It FAILS OPEN (logs a warning) if the API is unreachable, so an outage
    cannot block every registration.
    """

    API = "https://api.pwnedpasswords.com/range/"

    def validate(self, password, user=None):
        if not settings.HIBP_CHECK_ENABLED:
            return
        sha1 = hashlib.sha1(password.encode("utf-8")).hexdigest().upper()   # noqa: S324 - required by the HIBP API
        prefix, suffix = sha1[:5], sha1[5:]
        try:
            req = urllib.request.Request(self.API + prefix, headers={"Add-Padding": "true", "User-Agent": "SecureReg"})
            with urllib.request.urlopen(req, timeout=3) as resp:
                body = resp.read().decode()
        except OSError as exc:
            security_log.warning("HIBP check unavailable: %s", exc)
            return
        for line in body.splitlines():
            hash_suffix, _, count = line.partition(":")
            if hash_suffix == suffix and int(count or 0) > 0:
                raise ValidationError(
                    f"This password has appeared in {int(count):,} data breaches. Choose a different one.",
                    code="password_breached")

    def get_help_text(self):
        return "Your password must not appear in known data breaches."
