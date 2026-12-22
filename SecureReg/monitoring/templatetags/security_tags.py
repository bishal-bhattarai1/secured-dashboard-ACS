from django import template

from monitoring.labels import event_label as _event_label

register = template.Library()


@register.filter
def event_label(event_type):
    """{{ e.event_type|event_label }} -> "Sign-in failed"."""
    return _event_label(event_type)
