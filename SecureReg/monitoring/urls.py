from django.urls import path

from . import views

app_name = "monitoring"

urlpatterns = [
    path("dashboard/", views.dashboard, name="dashboard"),
    path("api/stats/", views.stats_api, name="stats_api"),
    path("api/live/", views.live_api, name="live_api"),
    path("blocked/block/", views.block_ip_manual, name="block_ip"),
    path("blocked/<int:pk>/unblock/", views.unblock_ip, name="unblock_ip"),
    path("users/", views.users_list, name="users"),
    path("users/<int:pk>/", views.user_detail, name="user_detail"),
    path("users/<int:pk>/action/", views.user_action, name="user_action"),
    path("users/<int:pk>/delete/", views.delete_user, name="delete_user"),
    path("invitations/", views.invitations, name="invitations"),
    path("invitations/<int:pk>/revoke/", views.revoke_invite, name="revoke_invite"),
    path("events/", views.events_list, name="events"),
    path("honeypot/", views.honeypot, name="honeypot"),
]
