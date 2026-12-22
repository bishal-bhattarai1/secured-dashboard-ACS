from django.urls import path

from . import views

app_name = "captcha"

urlpatterns = [
    path("new/", views.new_challenge, name="new"),
]
