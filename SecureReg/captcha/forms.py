"""
captcha/forms.py - reusable anti-bot protection for any form.

USAGE - a form only has to inherit the mixin and its template include the widget:

    class MyForm(BotProtectionMixin):           # adds `captcha`, `website`, `form_ts`
        ...
        def clean(self):
            self.clean_bot_protection()         # first, before any expensive work
            return super().clean()

    {% include "captcha/widget.html" %}

Three layers, cheapest first:
  1. HONEYPOT - a text field hidden with CSS. Humans never see it; naive
     bots fill every input. Filled -> rejected and reported to the IDS.
  2. TIMING - a signed timestamp of when the form was rendered. Submitting
     in under FORM_MIN_FILL_SECONDS (3 s) is not humanly possible. Signed
     with django.core.signing so a bot cannot forge an older value.
  3. CAPTCHA - text / math / grid / slider challenge (service.py), carried by
     CaptchaField and checked against the server-side record.

All three run in clean_bot_protection(), called at the START of the form's
clean(), so a bot never costs us a password hash.
"""
import time

from django import forms
from django.conf import settings
from django.core import signing

from monitoring.audit import log_event
from monitoring.models import HoneypotConfig

from . import service

TIMESTAMP_SALT = "captcha.form-timestamp"


class CaptchaInput(forms.Widget):
    """
    Reads the CAPTCHA's POST values (captcha_key, captcha_answer,
    captcha_telemetry, captcha_type) into one dict. The visible markup is
    captcha/widget.html, because it needs the challenge's images and tabs.
    """
    NAMES = ("key", "answer", "telemetry", "type")

    def value_from_datadict(self, data, files, name):
        return {part: data.get(f"captcha_{part}", "") for part in self.NAMES}

    def value_omitted_from_data(self, data, files, name):
        return not any(f"captcha_{part}" in data for part in self.NAMES)

    def render(self, name, value, attrs=None, renderer=None):
        return ""   # rendered by captcha/widget.html


class CaptchaField(forms.Field):
    """
    One form field for the whole CAPTCHA. clean() only checks that an answer
    was given and that the values are sane; the answer itself is verified in
    BotProtectionMixin.clean_bot_protection(), which has the session and runs
    in the right order (after the honeypot and timing checks).
    """
    widget = CaptchaInput
    default_error_messages = {"required": "Please complete the security check."}

    def __init__(self, **kwargs):
        kwargs.setdefault("label", "Security check")
        super().__init__(**kwargs)

    def to_python(self, value):
        value = value if isinstance(value, dict) else {}
        return {part: str(value.get(part, ""))[:service.MAX_TELEMETRY_LENGTH] for part in CaptchaInput.NAMES}

    def validate(self, value):
        if self.required and not value.get("answer"):
            raise forms.ValidationError(self.error_messages["required"], code="required")


class BotProtectionMixin(forms.Form):
    captcha = CaptchaField(required=False)
    website = forms.CharField(required=False, label="Leave this field empty",
                              widget=forms.TextInput(attrs={"autocomplete": "off", "tabindex": "-1"}))
    form_ts = forms.CharField(widget=forms.HiddenInput, required=False)

    #: Subclasses / views can turn the CAPTCHA off (e.g. login before failures).
    require_captcha = True

    def __init__(self, *args, request=None, captcha_kind=None, **kwargs):
        self.request = request
        self.captcha_kind = service.normalise_kind(captcha_kind)
        self._challenge = None
        super().__init__(*args, **kwargs)
        self.fields["form_ts"].initial = signing.dumps(time.time(), salt=TIMESTAMP_SALT)

    @property
    def session(self):
        return getattr(self.request, "session", None)

    @property
    def captcha_challenge(self):
        """A fresh challenge (bound to this session), created when the template renders the form."""
        if self._challenge is None and self.require_captcha:
            self._challenge = service.create_challenge(self.captcha_kind, session=self.session)
        return self._challenge

    def clean_bot_protection(self):
        """Run before any expensive work (e.g. password hashing). Raises ValidationError."""
        data = self.data
        if data.get("website") and HoneypotConfig.load().form_trap_enabled:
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
            value = self.fields["captcha"].to_python(self.fields["captcha"].widget.value_from_datadict(
                data, None, "captcha"))
            if not value["answer"]:
                self.add_error("captcha", "Please complete the security check.")
                raise forms.ValidationError("Security check missing.", code="captcha")
            ok, reason = service.validate(self.session, value["key"], value["answer"], value["telemetry"])
            if not ok:
                bot_like = reason in ("perfectly_straight_drag", "drag_too_fast", "too_few_moves",
                                      "missing_telemetry", "bad_telemetry", "keyboard_too_fast")
                log_event(self.request, "captcha_bot_drag" if bot_like else "captcha_failed",
                          severity="warning" if bot_like else "info", reason=reason)
                self.add_error("captcha", "Incorrect security check. A new one has been generated.")
                raise forms.ValidationError("Security check failed.", code="captcha")
