from django import template
from django.utils import timezone
from django.utils.timesince import timesince

from monitoring.labels import PERMISSION_LABELS
from monitoring.labels import event_label as _event_label

register = template.Library()


@register.filter
def event_label(event_type):
    """{{ e.event_type|event_label }} -> "Sign-in failed"."""
    return _event_label(event_type)


@register.filter
def permission_label(permission):
    """{{ "monitor.view"|permission_label }} -> "Open the security monitor"."""
    return PERMISSION_LABELS.get(permission, permission)


@register.filter
def detail_label(key):
    """{{ "failed_count"|detail_label }} -> "Failed count"."""
    return str(key).replace("_", " ").capitalize()


@register.filter
def ago(when):
    """{{ user.date_joined|ago }} -> "3 months ago", or "just now" in the first minute."""
    return "just now" if (timezone.now() - when).total_seconds() < 60 else f"{timesince(when, depth=1)} ago"
