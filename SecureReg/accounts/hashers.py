"""
accounts/hashers.py - Argon2id password hasher with a secret PEPPER.

Extends Django's built-in Argon2PasswordHasher.

    password --HMAC-SHA256(pepper)--> peppered --Argon2id(random salt)--> stored hash

SECURITY:
- SALT (random, per password, inside the hash string): identical passwords
  produce different hashes and rainbow tables are useless.
- PEPPER (settings.PASSWORD_PEPPER, kept in .env, NOT in the database): if only
  the database leaks (SQL injection, stolen backup), the attacker cannot even
  begin offline cracking without the pepper as well.
- ARGON2ID: memory-hard (64 MiB per guess), so GPU/ASIC cracking rigs lose
  most of their advantage. It is the OWASP first choice.
- The HMAC also turns any input into 64 hex characters, so huge passwords
  cannot make hashing expensive (hash-DoS).
- Different algorithm name ("argon2_peppered"), so Django knows which hasher
  made each hash and can transparently upgrade older ones at login.
"""
import hashlib
import hmac

from django.conf import settings
from django.contrib.auth.hashers import Argon2PasswordHasher


class PepperedArgon2PasswordHasher(Argon2PasswordHasher):
    algorithm = "argon2_peppered"

    # Cost parameters come from settings so they can be tuned with benchmark.py.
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
