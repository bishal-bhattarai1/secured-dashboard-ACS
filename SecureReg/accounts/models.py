"""
accounts/models.py - custom user model, password history and 2FA backup codes.

Sign-up is by INVITATION only: an admin enters an email address, the
invitee gets a single-use link (Invitation below) and finishes sign-up there.

All database access goes through the Django ORM - no raw SQL anywhere. The
ORM always sends values as bound parameters, separately from the SQL text,
so user input can never change the structure of a query (SQL injection).
"""
import hashlib
import secrets
from datetime import timedelta

from django.contrib.auth.hashers import check_password, make_password
from django.contrib.auth.models import AbstractUser, UserManager
from django.core.validators import MinLengthValidator, RegexValidator
from django.db import models
from django.db.models.functions import Lower
from django.utils import timezone

from . import crypto

# SECURITY: an ALLOW-list of characters. Blocking Unicode in usernames stops
# homoglyph attacks ("аdmin" with a Cyrillic "а" looks identical to "admin")
# and keeps usernames safe to show in logs and HTML.
username_validator = RegexValidator(
    regex=r"^[A-Za-z0-9_.-]+$",
    message="Username may contain only letters, digits and _ . -",
)


class SecureUserManager(UserManager):
    """
    - Usernames are looked up case-insensitively ('Alice' == 'alice').
    - Emails are looked up through the blind index, because the email column
      itself is encrypted and cannot be searched.
    """

    def get_by_natural_key(self, username):
        return self.get(username__iexact=username)

    def email_exists(self, email):
        return self.filter(email_index=crypto.blind_index(email)).exists()

    def create_superuser(self, username, email=None, password=None, **extra_fields):
        extra_fields.setdefault("role", User.Role.ADMIN)
        return super().create_superuser(username, email, password, **extra_fields)


# Old name, still referenced by migration 0001.
CaseInsensitiveUserManager = SecureUserManager


class User(AbstractUser):
    class Role(models.TextChoices):
        # SECURITY: role-based access control. Only "admin" may open the
        # security monitor (least privilege: normal users see only their own data).
        USER = "user", "User"
        ADMIN = "admin", "Admin"

    username = models.CharField(
        max_length=30,
        unique=True,
        validators=[MinLengthValidator(3), username_validator],
        help_text="3-30 characters: letters, digits and _ . -",
    )

    # ---- email: encrypted at rest + blind index ----
    # AbstractUser's plaintext `email` column is REPLACED by the `email`
    # property below, so the address is never stored in clear text.
    email_encrypted = models.TextField(blank=True, default="", editable=False)
    # SECURITY: UNIQUE on the keyed HMAC of the lower-cased email gives
    # case-insensitive uniqueness without storing the email in clear. NULL is
    # allowed (e.g. a superuser made without an email); NULLs never clash.
    email_index = models.CharField(max_length=64, unique=True, null=True, blank=True, editable=False)

    role = models.CharField(max_length=10, choices=Role.choices, default=Role.USER)

    # ---- brute-force protection (accounts/backends.py) ----
    failed_login_count = models.PositiveIntegerField(default=0)
    lockout_count = models.PositiveIntegerField(default=0)   # drives exponential back-off
    locked_until = models.DateTimeField(null=True, blank=True)
    # Shown to the user ("last sign-in from ...") so they can spot logins that were not theirs.
    last_login_ip = models.GenericIPAddressField(null=True, blank=True)

    # ---- password lifecycle ----
    password_changed_at = models.DateTimeField(default=timezone.now)

    # ---- two-factor authentication (accounts/totp.py) ----
    # SECURITY: the TOTP secret is Fernet-ENCRYPTED, never stored in plaintext.
    # It cannot be hashed because the server needs it to compute codes.
    totp_secret_encrypted = models.TextField(blank=True, default="")
    totp_enabled = models.BooleanField(default=False)
    # SECURITY: the last accepted time-step, so a code cannot be replayed
    # within its 30-second validity window.
    totp_last_used_step = models.BigIntegerField(default=0)

    objects = SecureUserManager()

    EMAIL_FIELD = "email"
    REQUIRED_FIELDS = []   # createsuperuser asks only for username + password

    class Meta:
        constraints = [
            # SECURITY: the DATABASE enforces case-insensitive uniqueness. The
            # form's clean_username check gives a friendly message, but alone
            # it would leave a race window between two simultaneous sign-ups.
            models.UniqueConstraint(Lower("username"), name="unique_username_ci"),
        ]

    # -- transparent email encryption --------------------------------------
    @property
    def email(self):
        if not self.email_encrypted:
            return ""
        return crypto.decrypt(self.email_encrypted)

    @email.setter
    def email(self, value):
        value = crypto.normalise_email(value)
        # SECURITY: the email is set ONCE (from the admin's invitation) and can
        # never be changed afterwards. It is the address the invitation and the
        # sign-up code were proven against, so swapping it would let an account
        # be moved to a mailbox nobody verified.
        if self.email_encrypted and value != self.email:
            raise ValueError("The email address of an account cannot be changed.")
        if value:
            self.email_encrypted = crypto.encrypt(value)
            self.email_index = crypto.blind_index(value)
        else:
            self.email_encrypted = ""
            self.email_index = None

    # -- helpers -----------------------------------------------------------
    @property
    def is_admin(self):
        return self.is_active and (self.role == self.Role.ADMIN or self.is_superuser)

    def can(self, perm):
        """RBAC check, e.g. user.can("users.manage") - see accounts/permissions.py."""
        from .permissions import has_perm
        return has_perm(self, perm)

    def save(self, *args, **kwargs):
        # A superuser is always an admin, and admins may use the Django admin.
        # One source of truth (role) instead of flags that can drift apart.
        if self.is_superuser:
            self.role = self.Role.ADMIN
        if self.role == self.Role.ADMIN:
            self.is_staff = True
        super().save(*args, **kwargs)

    def is_locked(self):
        return bool(self.locked_until and self.locked_until > timezone.now())

    def set_password(self, raw_password):
        super().set_password(raw_password)
        self.password_changed_at = timezone.now()


class PasswordHistory(models.Model):
    """
    Previous password HASHES (never plaintext), so a user cannot cycle back
    to a password that may already have been compromised.
    """
    user = models.ForeignKey(User, on_delete=models.CASCADE, related_name="password_history")
    password_hash = models.CharField(max_length=255)
    created_at = models.DateTimeField(auto_now_add=True)

    class Meta:
        ordering = ["-created_at", "-id"]

    @classmethod
    def record(cls, user, keep, previous_hash=None):
        """
        Store the user's CURRENT hash (and the one it replaced, if not stored
        yet). Keeps the current one plus `keep` previous ones, newest first,
        which is what PasswordHistoryValidator checks.
        """
        keep += 1   # the current password + `keep` previous passwords
        if previous_hash and not cls.objects.filter(user=user, password_hash=previous_hash).exists():
            cls.objects.create(user=user, password_hash=previous_hash)
        cls.objects.create(user=user, password_hash=user.password)
        old_ids = list(cls.objects.filter(user=user).values_list("id", flat=True)[keep:])
        cls.objects.filter(id__in=old_ids).delete()


class BackupCode(models.Model):
    """
    Single-use 2FA recovery codes, stored HASHED like passwords, so a
    database leak does not reveal usable codes.
    """
    user = models.ForeignKey(User, on_delete=models.CASCADE, related_name="backup_codes")
    code_hash = models.CharField(max_length=255)
    used_at = models.DateTimeField(null=True, blank=True)

    @classmethod
    def create_for(cls, user, codes):
        cls.objects.filter(user=user).delete()
        cls.objects.bulk_create([cls(user=user, code_hash=make_password(cls.normalise(c))) for c in codes])

    @staticmethod
    def normalise(code):
        """'K3F9-X2M7' and 'k3f9x2m7' are the same code."""
        return code.replace("-", "").replace(" ", "").lower()

    @classmethod
    def consume(cls, user, code):
        code = cls.normalise(code)
        for bc in cls.objects.filter(user=user, used_at__isnull=True):
            if check_password(code, bc.code_hash):
                bc.used_at = timezone.now()
                bc.save(update_fields=["used_at"])
                return True
        return False


class Invitation(models.Model):
    """
    An admin's invitation for ONE email address. The link in the invitation
    email is the only way to create an account (there is no public sign-up).

    SECURITY
    - The link holds a random 256-bit token (`secrets`). Only its SHA-256 is
      stored, so a database leak gives no usable links. (A fast hash is fine
      here: the token is random, not a guessable password.)
    - Single use, and it expires after INVITE_TTL_HOURS.
    - A new invitation for the same address replaces the old one, so only the
      newest link works. Deleting it (admin "Revoke") kills the link at once.
    - The email is encrypted at rest, like User.email.
    """
    email_encrypted = models.TextField(editable=False)
    email_index = models.CharField(max_length=64, db_index=True, editable=False)
    token_hash = models.CharField(max_length=64, unique=True, editable=False)
    invited_by = models.ForeignKey(User, null=True, blank=True, on_delete=models.SET_NULL, related_name="+")
    created_at = models.DateTimeField(default=timezone.now)
    expires_at = models.DateTimeField()
    used_at = models.DateTimeField(null=True, blank=True)
    used_by = models.CharField(max_length=30, blank=True)   # username of the account created

    class Meta:
        ordering = ["-created_at"]

    @property
    def email(self):
        return crypto.decrypt(self.email_encrypted)

    @staticmethod
    def hash_token(token):
        return hashlib.sha256(token.encode()).hexdigest()

    @classmethod
    def create_for(cls, email, invited_by, hours):
        """Make a new invitation; returns (invitation, raw_token). The raw token goes ONLY into the email."""
        email = crypto.normalise_email(email)
        index = crypto.blind_index(email)
        cls.objects.filter(email_index=index, used_at__isnull=True).delete()
        token = secrets.token_urlsafe(32)
        invitation = cls.objects.create(
            email_encrypted=crypto.encrypt(email), email_index=index, token_hash=cls.hash_token(token),
            invited_by=invited_by, expires_at=timezone.now() + timedelta(hours=hours))
        return invitation, token

    @classmethod
    def from_token(cls, token):
        """The usable invitation for this link token, or None."""
        if not token or len(token) > 100:
            return None
        invitation = cls.objects.filter(token_hash=cls.hash_token(token)).first()
        return invitation if invitation and invitation.is_usable() else None

    def is_usable(self):
        return self.used_at is None and self.expires_at > timezone.now()

    @property
    def status(self):
        if self.used_at:
            return "used"
        return "pending" if self.expires_at > timezone.now() else "expired"
