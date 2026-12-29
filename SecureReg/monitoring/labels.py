"""Plain-English names for security event types, shown in the UI."""

EVENT_LABELS = {
    "login_success": "Signed in",
    "login_failed": "Sign-in failed",
    "login_blocked_locked": "Sign-in refused: account locked",
    "login_password_ok_2fa_pending": "Password accepted, waiting for 2FA code",
    "logout": "Signed out",
    "session_timeout": "Signed out after inactivity",
    "account_locked": "Account locked after failed sign-ins",
    "registration_success": "Account created",
    "invite_sent": "Invitation sent",
    "invite_send_failed": "Invitation email could not be sent",
    "invite_revoked": "Invitation revoked",
    "invite_opened": "Invitation link opened",
    "invite_invalid": "Invalid or expired invitation link used",
    "registration_failed": "Sign-up rejected",
    "registration_otp_sent": "Email code sent",
    "registration_otp_resent": "New email code sent",
    "registration_otp_send_failed": "Email code could not be sent",
    "email_otp_failed": "Wrong email code",
    "email_verified": "Email address verified",
    "password_changed": "Password changed",
    "password_change_failed": "Password change rejected",
    "password_expired": "Password expired",
    "password_code_sent": "Password change code emailed",
    "password_code_send_failed": "Password change code could not be sent",
    "password_code_limit": "Too many password change codes requested",
    "2fa_enabled": "Two-factor turned on",
    "2fa_disabled": "Two-factor turned off",
    "2fa_disable_failed": "Two-factor removal refused",
    "2fa_codes_replaced": "New backup codes created",
    "2fa_codes_refused": "New backup codes refused",
    "2fa_failed": "Wrong two-factor code",
    "captcha_failed": "Security check failed",
    "captcha_bot_drag": "Bot-like slider drag",
    "bot_too_fast": "Form sent too fast for a person",
    "honeypot_triggered": "Hidden form field filled by a bot",
    "honeypot_trap_visit": "Decoy admin page visited",
    "honeypot_trap_login": "Login attempt on decoy admin page",
    "honeypot_settings_changed": "Honeypot settings changed",
    "attack_signature": "Attack pattern in request",
    "csrf_failure": "Forged or expired form",
    "rate_limited": "Too many requests",
    "ids_ip_blocked": "IP address blocked",
    "ids_distributed_attack": "Attack on one account from many IPs",
    "ip_unblocked": "IP address unblocked",
    "ip_blocked_by_admin": "IP address blocked by an admin",
    "unauthorised_dashboard_access": "Admin page refused",
    "admin_viewed_user": "Admin opened an account",
    "admin_user_action": "Admin changed an account",
    "admin_user_deleted": "Admin deleted an account",
}


def event_label(event_type):
    return EVENT_LABELS.get(event_type, event_type.replace("_", " ").capitalize())


PERMISSION_LABELS = {
    "account.view_own": "See their own account and activity",
    "account.change_own": "Change their own password and two-factor",
    "monitor.view": "Open the security monitor",
    "users.view_all": "See every account",
    "users.manage": "Change, lock and remove accounts",
    "events.view_all": "Read the full audit log",
    "ips.manage": "Block and unblock IP addresses",
    "honeypot.manage": "Manage the honeypot",
}


def details_text(details):
    return " ".join(f"{k}={v}" for k, v in (details or {}).items())
