"""
accounts/hashers.py - Argon2id password hasher with a secret PEPPER.

    password --HMAC-SHA256(pepper)--> --Argon2id(random salt)--> stored hash

SECURITY:
- SALT (random, per password): identical passwords get different hashes.
- PEPPER (in .env, NOT in the database): a stolen database alone cannot be cracked.
- ARGON2ID needs 64 MiB per guess, so GPU cracking loses most of its advantage.
"""
import hashlib
import hmac

from django.conf import settings
from django.contrib.auth.hashers import Argon2PasswordHasher


class PepperedArgon2PasswordHasher(Argon2PasswordHasher):
    algorithm = "argon2_peppered"

    # Cost parameters come from settings.py.
    @property
    def time_cost(self):
        return settings.ARGON2_TIME_COST

    @property
    def memory_cost(self):
        return settings.ARGON2_MEMORY_COST

    @property
    def parallelism(self):
        return settings.ARGON2_PARALLELISM

    @staticmethod
    def _pepper(password):
        key = settings.PASSWORD_PEPPER.encode()
        return hmac.new(key, str(password).encode("utf-8"), hashlib.sha256).hexdigest()

    def encode(self, password, salt):
        return super().encode(self._pepper(password), salt)

    def verify(self, password, encoded):
        # Argon2 verification in argon2-cffi is constant-time.
        return super().verify(self._pepper(password), encoded)

    def harden_runtime(self, password, encoded):
        # Called by Django when a hash's cost is OUT OF DATE, to equalise
        # timing with a full-cost hash (avoids leaking that via timing).
        return super().harden_runtime(self._pepper(password), encoded)
