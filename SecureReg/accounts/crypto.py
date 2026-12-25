"""
accounts/crypto.py - field encryption (Fernet) and the email blind index.

ENCRYPTION: emails and 2FA secrets are encrypted BEFORE they reach the
database, so a leaked database shows only ciphertext. The key is in .env.
Fernet = AES-128-CBC + HMAC-SHA256: changed ciphertext is detected, and the
same email encrypts differently every time.

BLIND INDEX: because every ciphertext is different, the database could not
enforce "one account per email". So we also store HMAC-SHA256(key, email). It
is always the same for one email, but useless to anyone without the key.
"""
import base64
import hashlib
import hmac

from cryptography.fernet import Fernet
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
