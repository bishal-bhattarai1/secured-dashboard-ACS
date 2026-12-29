"""
captcha/forms.py - anti-bot protection for any form. The form inherits
BotProtectionMixin and calls self.clean_bot_protection() first in clean();
its template includes captcha/widget.html.

Three layers, cheapest first, before any password hashing:
  1. HONEYPOT - a hidden field. Only bots fill it in.
  2. TIMING   - a signed timestamp. Nobody fills a form in under 3 seconds.
  3. CAPTCHA  - photo grid / text / math / slider challenge (service.py).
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
    captcha/widget.html, because it needs the challenge's images.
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

    def __init__(self, *args, request=None, **kwargs):
        self.request = request
        self._challenge = None
        super().__init__(*args, **kwargs)
        self.fields["form_ts"].initial = signing.dumps(time.time(), salt=TIMESTAMP_SALT)

    @property
    def session(self):
        return getattr(self.request, "session", None)

    @property
    def captcha_challenge(self):
        """
        For browsers WITHOUT JavaScript: a text or math challenge in the page,
        after the first submit. Otherwise captcha.js loads one into the pop-up.
        """
        if self._challenge is None and self.require_captcha and self.is_bound:
            kind = service.random_kind(self.session, service.NO_JS_KINDS)
            self._challenge = service.create_challenge(kind, session=self.session)
        return self._challenge

    def captcha_error_json(self):
        """For captcha.js: the message, and whether it must load a new check (tries used up or expired)."""
        return {"captcha_error": self.errors["captcha"][0],
                "captcha_new": not service.can_retry(self.session, self.data.get("captcha_key", ""))}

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
                raise forms.ValidationError({"captcha": "Please complete the security check."})
            ok, reason = service.validate(self.session, value["key"], value["answer"], value["telemetry"])
            if not ok:
                bot_like = reason in ("perfectly_straight_drag", "drag_too_fast", "too_few_moves",
                                      "missing_telemetry", "bad_telemetry", "keyboard_too_fast")
                log_event(self.request, "captcha_bot_drag" if bot_like else "captcha_failed",
                          severity="warning" if bot_like else "info", reason=reason)
                raise forms.ValidationError({"captcha": "That was not right. Please try again."})
