"""
captcha/forms.py - reusable anti-bot form mixin.

Three layers, cheapest first:
  1. HONEYPOT - a text field hidden with CSS. Humans never see it; naive
     bots fill every input. Filled -> rejected and reported to the IDS.
  2. TIMING - a signed timestamp of when the form was rendered. Submitting
     in under FORM_MIN_FILL_SECONDS is not humanly possible. The timestamp
     is signed (django.core.signing) so a bot cannot forge an old value.
  3. CAPTCHA - an image or maths challenge (captcha/service.py).
"""
import time

from django import forms
from django.conf import settings
from django.core import signing

from monitoring.audit import log_event

from . import service

TIMESTAMP_SALT = "captcha.form-timestamp"


class BotProtectionMixin(forms.Form):
    captcha_key = forms.CharField(widget=forms.HiddenInput, required=False)
    captcha_answer = forms.CharField(
        label="Security check", required=False, max_length=20,
        widget=forms.TextInput(attrs={"autocomplete": "off", "autocapitalize": "characters",
                                      "spellcheck": "false", "placeholder": "Type the characters / answer"}))
    website = forms.CharField(required=False, label="Leave this field empty",
                              widget=forms.TextInput(attrs={"autocomplete": "off", "tabindex": "-1"}))
    form_ts = forms.CharField(widget=forms.HiddenInput, required=False)

    #: Subclasses / views can turn the CAPTCHA off (e.g. login before failures).
    require_captcha = True

    def __init__(self, *args, request=None, captcha_kind=None, **kwargs):
        self.request = request
        self.captcha_kind = captcha_kind
        self._challenge = None
        super().__init__(*args, **kwargs)
        self.fields["form_ts"].initial = signing.dumps(time.time(), salt=TIMESTAMP_SALT)

    @property
    def captcha_challenge(self):
        """A fresh challenge, created lazily when the template renders the form."""
        if self._challenge is None and self.require_captcha:
            self._challenge = service.create_challenge(self.captcha_kind)
        return self._challenge

    def clean_bot_protection(self):
        """Run before any expensive work (e.g. password hashing). Raises ValidationError."""
        data = self.data
        if data.get("website"):
            log_event(self.request, "honeypot_triggered", severity="critical")
            raise forms.ValidationError("Request rejected.", code="bot")

        try:
            started = signing.loads(data.get("form_ts", ""), salt=TIMESTAMP_SALT, max_age=3600)
        except signing.BadSignature:
            raise forms.ValidationError("The form expired. Please try again.", code="form_expired")
        if time.time() - float(started) < settings.FORM_MIN_FILL_SECONDS:
            log_event(self.request, "bot_too_fast", severity="warning")
            raise forms.ValidationError("Form submitted too quickly. Please try again.", code="too_fast")

        if self.require_captcha:
            if not service.validate(data.get("captcha_key", ""), data.get("captcha_answer", "")):
                log_event(self.request, "captcha_failed", severity="info")
                self.add_error("captcha_answer", "Incorrect security check. A new one has been generated.")
                raise forms.ValidationError("Security check failed.", code="captcha")
