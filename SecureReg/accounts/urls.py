from django.urls import path

from . import views

app_name = "accounts"

urlpatterns = [
    # Two ways to sign up, both for normal users only: the public form, or an admin's invitation link.
    path("register/", views.register, name="register"),
    path("invite/<str:token>/", views.invite_link, name="invite_link"),
    path("signup/", views.signup, name="signup"),
    path("signup/verify/", views.verify_email, name="verify_email"),
    path("signup/verify/resend/", views.resend_email_code, name="resend_email_code"),
    path("signup/cancel/", views.cancel_registration, name="cancel_registration"),
    path("login/", views.login_view, name="login"),
    path("login/verify/", views.verify_2fa, name="verify_2fa"),
    path("logout/", views.logout_view, name="logout"),
    path("dashboard/", views.dashboard, name="dashboard"),
    path("password/change/", views.change_password, name="change_password"),
    path("password/change/code/", views.send_password_code, name="send_password_code"),
    path("2fa/", views.setup_2fa, name="setup_2fa"),
    path("2fa/backup-codes/", views.new_backup_codes, name="new_backup_codes"),
    path("2fa/disable/", views.disable_2fa, name="disable_2fa"),
]
