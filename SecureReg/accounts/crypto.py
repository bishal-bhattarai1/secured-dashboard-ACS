"""
accounts/crypto.py - field-level encryption (Fernet) and blind indexing.

WHY ENCRYPT FIELDS?
Personal data (email addresses) and 2FA secrets are encrypted BEFORE they
reach the database. If the database file or a backup leaks, or is dumped via
SQL injection, the attacker sees only ciphertext. The key (FERNET_KEY) lives
in .env, separate from the data (UK GDPR Art. 32: "encryption of personal data").

FERNET (cryptography library) = AES-128-CBC + HMAC-SHA256, encrypt-then-MAC:
- AUTHENTICATED: any tampering with the ciphertext in the DB is detected
  (InvalidToken) instead of silently decrypting to garbage.
- A random 128-bit IV per encryption, so the same email encrypts differently
  every time. Attackers cannot spot duplicate values by comparing ciphertexts.

BLIND INDEX - "how can email be UNIQUE if every ciphertext is different?"
We also store HMAC-SHA256(index_key, normalised_email). It is deterministic,
so the database can enforce UNIQUE on it and we can look users up by email,
but it is keyed: without the key an attacker cannot run a dictionary of
known email addresses through it to see who is registered (an unkeyed
SHA-256 could be brute-forced that way).
"""
import base64
import hashlib
import hmac

from cryptography.fernet import Fernet, InvalidToken  # noqa: F401  (re-exported for callers)
from django.conf import settings


def _fernet():
    return Fernet(settings.FERNET_KEY.encode())


def encrypt(plaintext: str) -> str:
    return _fernet().encrypt(plaintext.encode("utf-8")).decode()


def decrypt(token: str) -> str:
    """Raises cryptography.fernet.InvalidToken if the ciphertext was modified."""
    return _fernet().decrypt(token.encode()).decode("utf-8")


def _index_key():
    """
    SECURITY - KEY SEPARATION: the blind-index key is DERIVED from FERNET_KEY
    with HMAC and a fixed label, so one key is never used for two different
    jobs (encryption and indexing), while only one secret has to be managed.
    """
    master = base64.urlsafe_b64decode(settings.FERNET_KEY.encode())
    return hmac.new(master, b"securereg/email-blind-index/v1", hashlib.sha256).digest()


def normalise_email(email: str) -> str:
    """Lower-case and trim, so 'Alice@Example.com ' and 'alice@example.com' match."""
    return (email or "").strip().lower()


def blind_index(value: str) -> str:
    return hmac.new(_index_key(), normalise_email(value).encode("utf-8"), hashlib.sha256).hexdigest()
