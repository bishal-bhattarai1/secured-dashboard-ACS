from django.urls import path

from . import views

app_name = "monitoring"

urlpatterns = [
    path("dashboard/", views.dashboard, name="dashboard"),
    path("api/stats/", views.stats_api, name="stats_api"),
    path("blocked/<int:pk>/unblock/", views.unblock_ip, name="unblock_ip"),
]
