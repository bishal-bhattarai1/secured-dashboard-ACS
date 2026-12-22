"""
Move email to encrypted storage, add role / last_login_ip, rename the
failed-login counter.

Order matters for SECURITY and data safety:
  1. add the new encrypted columns,
  2. copy every existing email into them (encrypt + blind index),
  3. only then drop the plaintext email column,
so no account loses its email and no plaintext copy is left behind.
"""
from django.db import migrations, models


def encrypt_existing_emails(apps, schema_editor):
    from accounts import crypto   # real module: the historical model has no `email` property

    User = apps.get_model("accounts", "User")
    for user in User.objects.all():
        email = crypto.normalise_email(user.email)
        user.email_encrypted = crypto.encrypt(email) if email else ""
        user.email_index = crypto.blind_index(email) if email else None
        user.role = "admin" if user.is_superuser else "user"
        user.save(update_fields=["email_encrypted", "email_index", "role"])


def decrypt_emails_back(apps, schema_editor):
    from accounts import crypto

    User = apps.get_model("accounts", "User")
    for user in User.objects.all():
        user.email = crypto.decrypt(user.email_encrypted) if user.email_encrypted else ""
        user.save(update_fields=["email"])


class Migration(migrations.Migration):
    dependencies = [("accounts", "0001_initial")]

    operations = [
        migrations.RenameField("user", "failed_login_attempts", "failed_login_count"),
        migrations.AddField("user", "email_encrypted",
                            models.TextField(blank=True, default="", editable=False)),
        migrations.AddField("user", "email_index",
                            models.CharField(max_length=64, unique=True, null=True, blank=True, editable=False)),
        migrations.AddField("user", "role",
                            models.CharField(max_length=10, choices=[("user", "User"), ("admin", "Admin")],
                                             default="user")),
        migrations.AddField("user", "last_login_ip", models.GenericIPAddressField(null=True, blank=True)),
        migrations.RunPython(encrypt_existing_emails, decrypt_emails_back),
        migrations.RemoveConstraint("user", "unique_email_ci"),
        migrations.RemoveField("user", "email"),
    ]
