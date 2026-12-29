"""accounts/mailer.py - the one place that sends email (sign-up and password codes)."""
import logging

from django.conf import settings
from django.core.mail import send_mail
from django.template.loader import render_to_string

logger = logging.getLogger(__name__)


def send_template_email(to, subject, template, context):
    """Send templates/accounts/email/<template>.txt and .html. True if the mail server accepted it."""
    try:
        send_mail(
            subject=subject,
            message=render_to_string(f"accounts/email/{template}.txt", context),
            html_message=render_to_string(f"accounts/email/{template}.html", context),
            from_email=settings.DEFAULT_FROM_EMAIL,
            recipient_list=[to],
        )
        return True
    except Exception as exc:   # SMTP down, wrong app password, no internet...
        # SECURITY: log the error type only - never the code, the link or the address.
        logger.error("Could not send the %s email: %s", template, type(exc).__name__)
        return False
