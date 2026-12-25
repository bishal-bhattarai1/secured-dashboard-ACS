"""
accounts/forms.py - invitation sign-up, login and 2FA forms.

SECURITY: ALL validation happens here, on the server. The JavaScript in
static/js only improves usability; an attacker can skip it entirely with
curl, so nothing relies on it.
"""
from django import forms
from django.conf import settings
from django.contrib.auth import authenticate, get_user_model, password_validation
from django.contrib.auth.forms import PasswordChangeForm
from django.core.validators import MaxLengthValidator

from captcha.forms import BotProtectionMixin

from . import password_code, password_policy
from .email_otp import normalise_code
from .models import PasswordHistory, username_validator

User = get_user_model()

PASSWORD_WIDGET_ATTRS = {"class": "password-input", "maxlength": settings.PASSWORD_MAX_LENGTH}


class InviteSignupForm(BotProtectionMixin):
    """
    Sign-up from an admin's invitation link. The invitee picks a username and
    a password; the email address is NOT a field: it is fixed by the
    invitation, so nobody can swap in an address the admin did not approve.
    """
    username = forms.CharField(
        min_length=3, max_length=30,
        validators=[username_validator],
        widget=forms.TextInput(attrs={"autocomplete": "username", "autofocus": True,
                                      "pattern": "[A-Za-z0-9_.\\-]{3,30}", "spellcheck": "false"}),
        help_text="3-30 characters: letters, digits and _ . -")
    password1 = forms.CharField(
        label="Password", strip=False,   # SECURITY: never alter what the user typed; spaces are valid
        widget=forms.PasswordInput(attrs={**PASSWORD_WIDGET_ATTRS, "autocomplete": "new-password", "id": "id_password1"}))
    password2 = forms.CharField(
        label="Confirm password", strip=False,
        widget=forms.PasswordInput(attrs={**PASSWORD_WIDGET_ATTRS, "autocomplete": "new-password", "id": "id_password2"}))

    field_order = ["username", "password1", "password2", "website", "form_ts"]
    # No CAPTCHA on this page: only someone holding the single-use invitation
    # link gets here, and the emailed code proves the mailbox. The invisible
    # bot checks (hidden honeypot field, minimum fill time) still run.
    require_captcha = False

    def __init__(self, *args, email, **kwargs):
        super().__init__(*args, **kwargs)
        self.email = email

    def clean_username(self):
        username = self.cleaned_data["username"].strip()
        # SECURITY: case-insensitive check ("Admin" vs "admin"). The database
        # constraint (models.py) is the final guarantee against races.
        # Note: saying "not available" does reveal that the name exists; this
        # is unavoidable for usernames, so registration is rate-limited and
        # CAPTCHA-protected to stop it being used for bulk enumeration.
        if User.objects.filter(username__iexact=username).exists():
            raise forms.ValidationError("This username is not available.")
        return username

    def clean(self):
        # Anti-bot checks FIRST, before any expensive work.
        self.clean_bot_protection()
        cleaned = super().clean()
        cleaned["email"] = self.email
        if User.objects.email_exists(self.email):   # via the blind index (email is encrypted)
            raise forms.ValidationError("An account with this email address already exists. Sign in instead.")
        p1, p2 = cleaned.get("password1"), cleaned.get("password2")
        if p1 and p2 and p1 != p2:
            self.add_error("password2", "The two passwords do not match.")
        elif p1:
            # Runs EVERY validator in settings.AUTH_PASSWORD_VALIDATORS (Django's
            # built-ins + ours), with an unsaved user so similarity to the
            # username/email is also checked.
            temp_user = User(username=cleaned.get("username", ""), email=self.email)
            try:
                password_validation.validate_password(p1, temp_user)
            except forms.ValidationError as exc:
                self.add_error("password1", exc)
        return cleaned


def create_verified_user(pending):
    """
    Create the account from a pending registration whose email code was just
    verified. The password arrives already hashed (Argon2id, peppered).
    Raises IntegrityError if the username/email was taken meanwhile - the
    database constraints are the final guard against that race.
    """
    user = User(username=pending["username"], email=pending["email"])
    user.password = pending["password_hash"]
    user.save()
    PasswordHistory.record(user, settings.PASSWORD_HISTORY_COUNT)
    return user


class EmailCodeForm(forms.Form):
    code = forms.CharField(
        label="Verification code", max_length=12,
        widget=forms.TextInput(attrs={"autocomplete": "one-time-code", "inputmode": "numeric", "autofocus": True,
                                      "pattern": "[0-9 \\-]*", "placeholder": "123456", "spellcheck": "false",
                                      "class": "otp-input"}))

    def clean_code(self):
        code = normalise_code(self.cleaned_data["code"])
        if len(code) != settings.EMAIL_OTP_LENGTH:
            raise forms.ValidationError(f"Enter the {settings.EMAIL_OTP_LENGTH}-digit code from the email.")
        return code


class LoginForm(BotProtectionMixin):
    username = forms.CharField(max_length=30, widget=forms.TextInput(attrs={"autocomplete": "username", "autofocus": True}))
    password = forms.CharField(strip=False, max_length=settings.PASSWORD_MAX_LENGTH,
                               widget=forms.PasswordInput(attrs={**PASSWORD_WIDGET_ATTRS, "autocomplete": "current-password",
                                                                 "id": "id_password"}))
    field_order = ["username", "password", "captcha", "website", "form_ts"]

    # SECURITY: ONE generic message for every failure (unknown user, wrong
    # password, locked, inactive) so the response never tells an attacker
    # which usernames exist (user enumeration).
    GENERIC_ERROR = "Invalid username or password. Accounts are temporarily locked after repeated failures."

    # SECURITY: CAPTCHA on EVERY sign-in, so password guessing cannot be automated.
    require_captcha = True

    def __init__(self, *args, **kwargs):
        super().__init__(*args, **kwargs)
        self.user = None

    def clean(self):
        self.clean_bot_protection()   # before authenticate(), so bots never cost a hash
        cleaned = super().clean()
        username, password = cleaned.get("username"), cleaned.get("password")
        if username and password:
            self.user = authenticate(self.request, username=username, password=password)
            if self.user is None:
                raise forms.ValidationError(self.GENERIC_ERROR, code="invalid_login")
        return cleaned


class TOTPCodeForm(forms.Form):
    code = forms.CharField(
        label="Authentication code", max_length=12,
        widget=forms.TextInput(attrs={"autocomplete": "one-time-code", "inputmode": "numeric", "autofocus": True,
                                      "placeholder": "123456 or backup code", "spellcheck": "false"}))


class TOTPSetupForm(TOTPCodeForm):
    """First code while turning 2FA on: only the app's 6-digit code (there are no backup codes yet)."""
    code = forms.CharField(
        label="6-digit code from the app", max_length=12,
        widget=forms.TextInput(attrs={"autocomplete": "one-time-code", "inputmode": "numeric", "pattern": "[0-9 ]*",
                                      "placeholder": "123456", "spellcheck": "false", "class": "otp-input"}))


class Disable2FAForm(forms.Form):
    password = forms.CharField(strip=False, widget=forms.PasswordInput(attrs={"autocomplete": "current-password"}))
    code = forms.CharField(label="Current authentication code", max_length=12,
                           widget=forms.TextInput(attrs={"autocomplete": "one-time-code", "inputmode": "numeric"}))


class EmailedCodeInput(forms.TextInput):
    """Code box on the change-password page. Only ever re-displays a 6-digit code, never a typed password."""

    def format_value(self, value):
        return value if value and password_code.looks_like_code(value) else ""


class SecurePasswordChangeForm(PasswordChangeForm):
    """
    Django's built-in PasswordChangeForm: it requires the OLD password (so a
    hijacked session cannot silently change it) and runs every configured
    validator - including our PasswordHistoryValidator - on the new one.

    A user who forgot the old password can type a code emailed to the
    registered address in its place (accounts/password_code.py).
    """

    error_messages = {**PasswordChangeForm.error_messages,
                      "password_incorrect": "Current password is incorrect. Try again, or use an emailed code."}

    def __init__(self, *args, session=None, code_mode=False, **kwargs):
        super().__init__(*args, **kwargs)
        self.session = session
        self.used_code = False
        self.code_mode = code_mode   # show a code box instead of the password box
        self.fields["old_password"].label = "Current password"
        self.fields["new_password2"].label = "Repeat new password"
        for name in ("old_password", "new_password1", "new_password2"):
            self.fields[name].widget.attrs.update(PASSWORD_WIDGET_ATTRS)
            # Bound the old password too, so it cannot be used for hash-DoS.
            self.fields[name].validators.append(MaxLengthValidator(settings.PASSWORD_MAX_LENGTH))
        self.fields["new_password1"].widget.attrs["id"] = "id_password1"
        self.fields["new_password2"].widget.attrs["id"] = "id_password2"
        self.fields["new_password1"].help_text = ""
        if code_mode:
            field = self.fields["old_password"]
            field.label = "Code from the email"
            field.widget = EmailedCodeInput(attrs={
                "autocomplete": "one-time-code", "inputmode": "numeric", "autofocus": True, "placeholder": "123456",
                "spellcheck": "false", "class": "otp-input", "id": "id_code", "maxlength": 12})

    def clean_old_password(self):
        value = self.cleaned_data["old_password"]
        if self.session is not None and password_code.looks_like_code(value):
            if password_code.check(self.session, self.user, value):
                self.used_code = True
                return value
            raise forms.ValidationError("That code is wrong or no longer works. Check the newest email, or ask for "
                                        "a new code.", code="password_code_incorrect")
        return super().clean_old_password()

    def clean(self):
        # SECURITY: minimum password age - stops a user cycling through new
        # passwords to get back to an old one past the history check. Skipped
        # when the password has expired (see accounts/password_policy.py), and
        # with an emailed code: someone who forgot the password cannot wait.
        # The per-account limit on codes and the history check still apply.
        wait = password_policy.min_age_remaining(self.user)
        if wait.total_seconds() > 0 and not self.used_code:
            hours, rem = divmod(int(wait.total_seconds()) + 59, 3600)
            when = f"{hours} h {rem // 60} min" if hours else f"{rem // 60} min"
            raise forms.ValidationError(
                f"You changed your password recently. You can change it again in {when}. "
                "Forgotten it? Use an emailed code instead.", code="password_too_new")
        return super().clean()
