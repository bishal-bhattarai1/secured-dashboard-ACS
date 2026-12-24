"""monitoring/forms.py - admin panel forms."""
from django import forms
from django.contrib.auth import get_user_model

from accounts import crypto

from .honeypot import path_problem
from .models import HoneypotConfig


class HoneypotConfigForm(forms.ModelForm):
    class Meta:
        model = HoneypotConfig
        fields = ["form_trap_enabled", "fake_admin_enabled", "auto_block_enabled", "block_minutes",
                  "visit_block_threshold", "trap_paths"]
        labels = {
            "form_trap_enabled": "Hidden form field trap",
            "fake_admin_enabled": "Fake admin login pages",
            "auto_block_enabled": "Automatically block trapped IPs",
            "block_minutes": "Block for (minutes)",
            "visit_block_threshold": "Block after this many decoy visits",
            "trap_paths": "Decoy paths",
        }
        widgets = {"trap_paths": forms.Textarea(attrs={"rows": 7, "spellcheck": "false"})}

    def clean_block_minutes(self):
        value = self.cleaned_data["block_minutes"]
        if not 1 <= value <= 7 * 24 * 60:
            raise forms.ValidationError("Choose between 1 minute and 7 days (10080).")
        return value

    def clean_visit_block_threshold(self):
        value = self.cleaned_data["visit_block_threshold"]
        if not 1 <= value <= 100:
            raise forms.ValidationError("Choose between 1 and 100.")
        return value

    def clean_trap_paths(self):
        lines = [line.strip() for line in self.cleaned_data["trap_paths"].splitlines() if line.strip()]
        if len(lines) > 30:
            raise forms.ValidationError("At most 30 decoy paths.")
        errors = [msg for msg in (path_problem(line) for line in lines) if msg]
        if errors:
            raise forms.ValidationError(errors)
        seen = []
        for line in lines:
            norm = line.strip("/").lower()
            if norm not in seen:
                seen.append(norm)
        return "\n".join(f"{p}/" if "." not in p.rsplit("/", 1)[-1] else p for p in seen)


class InviteForm(forms.Form):
    email = forms.EmailField(
        label="Email address", max_length=254,
        widget=forms.EmailInput(attrs={"autocomplete": "off", "placeholder": "name@gmail.com", "autofocus": True}))

    def clean_email(self):
        email = crypto.normalise_email(self.cleaned_data["email"])
        if get_user_model().objects.email_exists(email):
            raise forms.ValidationError("An account with this email address already exists.")
        return email
