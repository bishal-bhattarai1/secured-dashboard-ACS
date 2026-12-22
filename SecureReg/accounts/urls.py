from django.urls import path

from . import views

app_name = "accounts"

urlpatterns = [
    path("register/", views.register, name="register"),
    path("register/verify/", views.verify_email, name="verify_email"),
    path("register/verify/resend/", views.resend_email_code, name="resend_email_code"),
    path("register/cancel/", views.cancel_registration, name="cancel_registration"),
    path("login/", views.login_view, name="login"),
    path("login/verify/", views.verify_2fa, name="verify_2fa"),
    path("logout/", views.logout_view, name="logout"),
    path("dashboard/", views.dashboard, name="dashboard"),
    path("password/change/", views.change_password, name="change_password"),
    path("2fa/", views.setup_2fa, name="setup_2fa"),
    path("2fa/disable/", views.disable_2fa, name="disable_2fa"),
]
