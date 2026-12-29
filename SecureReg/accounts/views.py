"""
accounts/views.py - sign-up (public or by invitation), login (+2FA), logout, dashboard,
password change and 2FA management.
"""
import json
import time

import segno
from django.conf import settings
from django.contrib import messages
from django.contrib.auth import get_user_model, login, logout, update_session_auth_hash
from django.contrib.auth.decorators import login_required
from django.db import IntegrityError, transaction
from django.http import JsonResponse
from django.shortcuts import redirect, render, resolve_url
from django.utils import timezone
from django.utils.http import url_has_allowed_host_and_scheme
from django.views.decorators.http import require_GET, require_http_methods, require_POST

from monitoring.audit import log_event
from monitoring.ids import ADMIN_ONLY_EVENTS
from monitoring.models import SecurityEvent
from monitoring.utils import get_client_ip

from . import crypto, email_otp, invites, password_code, totp
from .forms import (BackupCodeForm, Confirm2FAForm, EmailCodeForm, InviteSignupForm, LoginForm, RegisterForm,
                    SecurePasswordChangeForm, TOTPCodeForm, create_verified_user)
from .models import BackupCode, Invitation, PasswordHistory
from .password_strength import estimate_strength, load_wordlist
from .ratelimit import count_hit, rate_limit

User = get_user_model()
BACKEND = "accounts.backends.LockoutModelBackend"
MAX_2FA_ATTEMPTS = 5


def _safe_next(request, default="accounts:dashboard"):
    """
    SECURITY: OPEN-REDIRECT protection. A link like /login?next=https://evil.com
    would send users to a phishing site after a genuine login. Only
    same-host relative URLs are allowed.
    """
    nxt = request.POST.get("next") or request.GET.get("next")
    if nxt and url_has_allowed_host_and_scheme(nxt, allowed_hosts={request.get_host()},
                                               require_https=request.is_secure()):
        return nxt
    return default


def _complete_login(request, user, method):
    """
    SECURITY: django.contrib.auth.login() rotates the session key, which
    prevents SESSION FIXATION (an attacker planting a known session id in the
    victim's browser before they log in).
    """
    login(request, user, backend=BACKEND)
    user.last_login_ip = get_client_ip(request)
    user.save(update_fields=["last_login_ip"])
    request.session["last_activity"] = int(time.time())
    log_event(request, "login_success", username=user.username, method=method)


def _matching_step(secret, code, last_step=0):
    """Check a 2FA app code: the time-step it matches, or None (see accounts/totp.py)."""
    return totp.verify(secret, code, last_used_step=last_step, window=settings.TOTP_VALID_WINDOW,
                       period=settings.TOTP_PERIOD, digits=settings.TOTP_DIGITS)


# --------------------------------------- sign-up: public or by invitation
def _back_to_signup(request):
    """Where to send someone whose sign-up step failed: their invitation's form, or the public one."""
    if invites.current(request.session) is not None:
        return redirect("accounts:signup")
    return redirect("accounts:register")


def _email_signup_code(request, email, username, code, event):
    """Email a sign-up code and log it. If it fails, the next page says so and allows a resend."""
    sent = email_otp.send_code_email(email, username, code)
    log_event(request, event if sent else "registration_otp_send_failed", username=username,
              severity="info" if sent else "warning")
    if not sent:
        email_otp.mark_send_failed(request.session)
    return sent


def _start_signup(request, data, invite_id=None):
    """
    The form is valid. No account yet: it is created only after the emailed
    code is entered (accounts/email_otp.py), proving the address is theirs.
    """
    code = email_otp.start(request.session, data["username"], data["email"], data["password1"], invite_id)
    _email_signup_code(request, data["email"], data["username"], code, "registration_otp_sent")


def _log_rejected_signup(request, form):
    # Field NAMES only - never the submitted values.
    log_event(request, "registration_failed", username=request.POST.get("username", ""),
              fields=",".join(sorted(form.errors.keys())))


def _mailbox_flooded(email):
    """
    SECURITY: anyone can type anyone's address into the public form, so limit
    the sign-ups per ADDRESS too; the per-IP limit does not stop many clients.
    """
    count = count_hit(f"signup-email:{crypto.blind_index(email)}", settings.SIGNUP_EMAIL_WINDOW_SECONDS)
    return count > settings.SIGNUP_EMAIL_MAX_STARTS


@require_http_methods(["GET", "POST"])
@rate_limit("register", methods=("POST",))
def register(request):
    """
    Step 1 of public sign-up, open to everyone. It only ever makes normal
    users (see create_verified_user). Like login_view, it answers captcha.js
    with JSON and a plain form post with a page.
    """
    background = request.headers.get("X-Requested-With") == "fetch"
    if request.user.is_authenticated:
        return redirect("accounts:dashboard")
    form = RegisterForm(request.POST if request.method == "POST" else None, request=request)
    if request.method == "POST":
        if form.is_valid() and _mailbox_flooded(form.cleaned_data["email"]):
            form.add_error("email", "Too many codes were requested for this address. Please try again in an hour.")
        if form.is_valid():
            invites.forget(request.session)   # this sign-up does not use an invitation opened earlier
            _start_signup(request, form.cleaned_data)
            target = "accounts:verify_email"
            return JsonResponse({"redirect": resolve_url(target)}) if background else redirect(target)
        _log_rejected_signup(request, form)
        if background:
            if form.has_error("captcha"):
                return JsonResponse(form.captcha_error_json())
            return JsonResponse({"error": " ".join(form.non_field_errors()),
                                 "field_errors": {k: v for k, v in form.errors.items() if k in form.fields},
                                 "expired": form.has_error("__all__", "form_expired")})
    return render(request, "accounts/signup.html", {"form": form})


@require_GET
@rate_limit("invite_link")
def invite_link(request, token):
    """The link in the invitation email. Keeps the token in the session and drops it from the URL."""
    if request.user.is_authenticated:
        messages.info(request, "You are already signed in. Sign out first to use an invitation.")
        return redirect("accounts:dashboard")
    invitation = Invitation.from_token(token)
    if invitation is None:
        log_event(request, "invite_invalid", severity="warning")
        messages.error(request, "This invitation link is not valid. It may have expired, been used already or "
                                "been replaced by a newer one. You can create an account without an invitation.")
        return redirect("accounts:login")
    email_otp.clear(request.session)
    invites.remember(request.session, token)
    log_event(request, "invite_opened", invite=invitation.pk)
    # Not a redirect: the click comes from the mail site, so it is a cross-site request and the
    # browser withholds the SameSite=Strict session cookie for the whole redirect chain. This page
    # is on our own site, so its move on to the sign-up form is same-site and the cookie is sent.
    return render(request, "accounts/invite_continue.html", {"email": invitation.email})


@require_http_methods(["GET", "POST"])
@rate_limit("register", methods=("POST",))
def signup(request):
    """Step 1 of sign-up by invitation: pick a username and password for the invited email."""
    if request.user.is_authenticated:
        messages.info(request, "You are signed in already. To use an invitation, sign out first or open the "
                               "link in a private window.")
        return redirect("accounts:dashboard")
    invitation = invites.current(request.session)
    if invitation is None:
        messages.info(request, "No valid invitation is open in this browser. You can create an account here instead.")
        return redirect("accounts:register")
    email = invitation.email
    form = InviteSignupForm(request.POST or None, request=request, email=email)
    if request.method == "POST":
        if form.is_valid():
            _start_signup(request, {**form.cleaned_data, "email": email}, invitation.pk)
            return redirect("accounts:verify_email")
        _log_rejected_signup(request, form)
    return render(request, "accounts/signup.html", {"form": form, "invited_email": email})


OTP_ERRORS = {
    "wrong": "That code is not correct.",
    "code_expired": "That code has expired. Press \"Send a new code\".",
}


def _create_account(request, verified):
    """The emailed code was right: create the account and use up the invitation, if there is one."""
    username, invite_id = verified["username"], verified["invite_id"]
    try:
        with transaction.atomic():
            if invite_id is not None:
                # The admin may have revoked the invitation while the code was pending.
                invitation = Invitation.objects.select_for_update().filter(pk=invite_id).first()
                if invitation is None or not invitation.is_usable():
                    invites.forget(request.session)
                    log_event(request, "registration_failed", username=username, fields="invite")
                    messages.error(request, "Your invitation is no longer valid. You can create an account without one.")
                    return redirect("accounts:login")
                invitation.used_at = timezone.now()
                invitation.used_by = username
                invitation.save(update_fields=["used_at", "used_by"])
            create_verified_user(verified)
    except IntegrityError:
        # Someone else took the username/email while this code was pending.
        log_event(request, "registration_failed", username=username, fields="race")
        messages.error(request, "That username or email was registered by someone else meanwhile. "
                                "Please choose another.")
        return _back_to_signup(request)
    invites.forget(request.session)
    log_event(request, "email_verified", username=username)
    log_event(request, "registration_success", username=username,
              **({"invite": invite_id} if invite_id is not None else {"source": "public"}))
    # No automatic sign-in: the person signs in normally (password + CAPTCHA).
    messages.success(request, "Email verified and your account is ready. Sign in with your username and password.")
    return redirect("accounts:login")


@require_http_methods(["GET", "POST"])
@rate_limit("verify_email", methods=("POST",))
def verify_email(request):
    """Step 2 of sign-up: enter the 6-digit code that was emailed. Success creates the account."""
    if request.user.is_authenticated:
        return redirect("accounts:dashboard")
    pending = email_otp.load(request.session)
    if pending is None:
        messages.error(request, "Your sign-up has expired or was not started. Please fill in the form again.")
        return _back_to_signup(request)

    form = EmailCodeForm(request.POST or None)
    if request.method == "POST" and form.is_valid():
        verified, reason = email_otp.verify(request.session, form.cleaned_data["code"])
        if verified:
            return _create_account(request, verified)

        log_event(request, "email_otp_failed", username=pending["username"], severity="warning", reason=reason)
        if reason in ("too_many_attempts", "expired"):
            messages.error(request, "Too many incorrect codes. For your security the sign-up was cancelled - "
                                    "please start again.")
            return _back_to_signup(request)
        form.add_error("code", OTP_ERRORS[reason])
        pending = email_otp.load(request.session)

    return render(request, "accounts/verify_email.html", {
        "form": form,
        "masked_email": email_otp.mask_email(pending["email"]),
        "send_failed": pending.get("send_failed", False),
        "attempts_left": settings.EMAIL_OTP_MAX_ATTEMPTS - pending["attempts"],
        "resend_wait": email_otp.resend_wait(pending),
        "resends_left": settings.EMAIL_OTP_MAX_RESENDS - pending["resends"],
        "minutes": settings.EMAIL_OTP_TTL_SECONDS // 60,
        "console_email": settings.EMAIL_BACKEND.endswith("console.EmailBackend"),
    })


@require_POST
@rate_limit("resend_otp")
def resend_email_code(request):
    pending = email_otp.load(request.session)
    if pending is None:
        messages.error(request, "Your sign-up has expired. Please fill in the form again.")
        return _back_to_signup(request)
    code, reason = email_otp.resend(request.session)
    if code is None:
        if reason == "too_many":
            messages.error(request, "You have asked for the maximum number of new codes. Use the last one, "
                                    "or start the sign-up again.")
        else:
            messages.warning(request, f"Please wait {email_otp.resend_wait(pending)} seconds before asking for "
                                      "a new code.")
        return redirect("accounts:verify_email")
    if _email_signup_code(request, pending["email"], pending["username"], code, "registration_otp_resent"):
        messages.success(request, "A new code has been sent. The old code no longer works.")
    return redirect("accounts:verify_email")


@require_POST
def cancel_registration(request):
    """Back to the sign-up form (e.g. to pick another username). An invitation stays usable."""
    email_otp.clear(request.session)
    messages.info(request, "Sign-up restarted. Choose your username and password again.")
    return _back_to_signup(request)


# ------------------------------------------------------------------ login
@require_http_methods(["GET", "POST"])
@rate_limit("login", methods=("POST",))
def login_view(request):
    """
    static/js/captcha.js posts the form in the background, so that a wrong
    answer keeps the pop-up open, and gets JSON back. A plain form post (no
    JavaScript) gets the same checks and an ordinary page or redirect.
    """
    background = request.headers.get("X-Requested-With") == "fetch"

    def go(target):
        return JsonResponse({"redirect": resolve_url(target)}) if background else redirect(target)

    if request.user.is_authenticated:
        return redirect("accounts:dashboard")
    form = LoginForm(request.POST if request.method == "POST" else None, request=request)
    if request.method == "POST" and form.is_valid():
        user = form.user
        if user.totp_enabled:
            # Password OK but 2FA still required: do NOT log in yet. Store a
            # short-lived "pending" marker, and rotate the session key.
            request.session.cycle_key()
            request.session["pending_2fa"] = {"uid": user.pk, "ts": int(time.time()), "attempts": 0,
                                              "next": _safe_next(request, "")}
            log_event(request, "login_password_ok_2fa_pending", username=user.username)
            return go("accounts:verify_2fa")
        _complete_login(request, user, method="password")
        return go(_safe_next(request))
    if request.method == "POST" and background:
        if form.has_error("captcha"):
            return JsonResponse(form.captcha_error_json())
        return JsonResponse({"error": " ".join(m for errors in form.errors.values() for m in errors),
                             "expired": form.has_error("__all__", "form_expired")})
    return render(request, "accounts/login.html", {"form": form, "next": request.GET.get("next", "")})


@require_http_methods(["GET", "POST"])
@rate_limit("verify_2fa", methods=("POST",))
def verify_2fa(request):
    pending = request.session.get("pending_2fa")
    if not pending or time.time() - pending["ts"] > settings.PENDING_2FA_TTL_SECONDS:
        # SECURITY: the half-authenticated state expires, so an abandoned
        # session cannot be finished later by someone else.
        request.session.pop("pending_2fa", None)
        messages.error(request, "Your sign-in expired. Please start again.")
        return redirect("accounts:login")

    user = User.objects.filter(pk=pending["uid"], is_active=True).first()
    if user is None or not user.totp_enabled:
        request.session.pop("pending_2fa", None)
        return redirect("accounts:login")

    # ?backup=1 only changes how the box looks: either kind of code is accepted on both.
    backup = "backup" in request.GET
    form = (BackupCodeForm if backup else TOTPCodeForm)(request.POST or None)
    if not backup:
        form.fields["code"].widget.attrs["autofocus"] = True
    if request.method == "POST" and form.is_valid():
        code = form.cleaned_data["code"].strip()
        secret = crypto.decrypt(user.totp_secret_encrypted)
        step = _matching_step(secret, code, user.totp_last_used_step)
        method = None
        if step is not None:
            user.totp_last_used_step = step   # replay protection
            user.save(update_fields=["totp_last_used_step"])
            method = "password+totp"
        elif len(code) > settings.TOTP_DIGITS and BackupCode.consume(user, code):
            method = "password+backup_code"
            remaining = user.backup_codes.filter(used_at__isnull=True).count()
            messages.warning(request, f"Backup code used. {remaining} left. You can get new ones from My account.")

        if method:
            nxt = pending.get("next") or "accounts:dashboard"
            request.session.pop("pending_2fa", None)
            _complete_login(request, user, method=method)
            return redirect(nxt)

        # SECURITY: limit guesses per pending login (1,000,000 codes, but only 5 tries).
        pending["attempts"] += 1
        request.session["pending_2fa"] = pending
        log_event(request, "2fa_failed", username=user.username, severity="warning", attempt=pending["attempts"])
        if pending["attempts"] >= MAX_2FA_ATTEMPTS:
            request.session.pop("pending_2fa", None)
            log_event(request, "login_failed", username=user.username, severity="warning", reason="2fa_attempts")
            messages.error(request, "Too many incorrect codes. Please sign in again.")
            return redirect("accounts:login")
        form.add_error("code", "Incorrect or already-used code.")
    return render(request, "accounts/verify_2fa.html", {"form": form, "backup": backup})


@require_POST   # SECURITY: logout via GET could be triggered cross-site by an <img> tag
def logout_view(request):
    if request.user.is_authenticated:
        log_event(request, "logout", username=request.user.username)
    logout(request)   # deletes the server-side session and the cookie's validity
    messages.info(request, "You have been signed out.")
    return redirect("accounts:login")


# -------------------------------------------------------------- dashboard
@login_required
def dashboard(request):
    # Showing recent account activity lets users notice logins they did not make.
    # SECURITY: honeypot and IDS records are for admins only. An attacker typing
    # this username into a decoy login is logged under the username, but the
    # user must not see trap details (and so cannot learn how the traps work).
    user = request.user
    events = SecurityEvent.objects.for_username(user.username)
    # The newest sign-in is this one; the one before it is what shows a stranger was here.
    earlier = events.filter(event_type="login_success", timestamp__lt=user.last_login or timezone.now())
    age = timezone.now() - user.password_changed_at
    protections = [True, user.totp_enabled, bool(user.email)]
    return render(request, "accounts/dashboard.html", {
        "activity": events.exclude(event_type__in=ADMIN_ONLY_EVENTS)[:8],
        "previous_sign_in": earlier.first(),
        "password_life_left": max(0, 100 - int(100 * age / settings.PASSWORD_MAX_AGE)),   # per cent
        "protections": sorted(protections, reverse=True), "protections_on": sum(protections),
        "wrong_passwords": SecurityEvent.objects.wrong_passwords_24h([user.username]).get(user.username.lower(), 0),
        "backup_codes_left": user.backup_codes.filter(used_at__isnull=True).count(),
    })


@login_required
@require_http_methods(["GET", "POST"])
@rate_limit("change_password", methods=("POST",))
def change_password(request):
    # A live emailed code switches the page to the code box, unless the user goes back to the password.
    code_mode = (password_code.load(request.session, request.user) is not None
                 and request.GET.get("use") != "password")
    form = SecurePasswordChangeForm(request.user, request.POST or None, session=request.session, code_mode=code_mode)
    if request.method == "POST":
        previous_hash = request.user.password
        if form.is_valid():
            user = form.save()
            PasswordHistory.record(user, settings.PASSWORD_HISTORY_COUNT, previous_hash=previous_hash)
            # SECURITY: changing the password changes the session auth hash,
            # which INVALIDATES ALL OTHER SESSIONS (e.g. an attacker's).
            # update_session_auth_hash keeps only THIS session logged in.
            update_session_auth_hash(request, user)
            request.session.cycle_key()
            password_code.clear(request.session)   # single use
            log_event(request, "password_changed", username=user.username,
                      method="email_code" if form.used_code else "old_password")
            messages.success(request, "Password changed. All other sessions have been signed out.")
            return redirect("accounts:dashboard")
        log_event(request, "password_change_failed", username=request.user.username, severity="warning",
                  fields=",".join(sorted(form.errors.keys())))
    return render(request, "accounts/change_password.html", {
        "form": form, "history_count": settings.PASSWORD_HISTORY_COUNT,
        "code_minutes_left": password_code.minutes_left(request.session, request.user),
        "resend_wait": password_code.resend_wait(request.session, request.user),
        "masked_email": email_otp.mask_email(request.user.email) if request.user.email else "",
    })


@login_required
@require_POST
@rate_limit("password_code")
def send_password_code(request):
    """Forgot the current password: email a code that can be typed in its place."""
    user = request.user
    wait = password_code.resend_wait(request.session, user)
    if not user.email:
        messages.error(request, "Your account has no email address, so a code cannot be sent. Ask an administrator.")
    elif wait > 0:
        messages.warning(request, f"Please wait {wait} seconds before asking for a new code.")
    elif not password_code.may_send(user):
        log_event(request, "password_code_limit", username=user.username, severity="warning")
        messages.error(request, "Too many codes requested. Please try again in an hour.")
    else:
        code = password_code.start(request.session, user)
        sent = password_code.send_email(user, code)
        log_event(request, "password_code_sent" if sent else "password_code_send_failed", username=user.username,
                  severity="info" if sent else "warning")
        if not sent:   # when it was sent, the page itself says so next to the code box
            password_code.clear(request.session)
            messages.error(request, "We could not send the email. Please try again.")
    return redirect("accounts:change_password")


# -------------------------------------------------------------------- 2FA
@login_required
@require_http_methods(["GET", "POST"])
def setup_2fa(request):
    user = request.user
    if user.totp_enabled:
        left, total = user.backup_codes.filter(used_at__isnull=True).count(), settings.TOTP_BACKUP_CODE_COUNT
        return render(request, "accounts/setup_2fa.html", {
            "enabled": True, "disable_form": Confirm2FAForm(), "codes_form": Confirm2FAForm(auto_id="codes_%s"),
            "backup_codes_left": left, "backup_codes_total": total,
            "backup_code_pips": [i < left for i in range(total)]})

    # The candidate secret is kept (encrypted) in the server-side session until
    # the user proves their app works - 2FA is never switched on unverified.
    enc = request.session.get("totp_setup_secret")
    if request.method == "GET" or not enc:
        secret = totp.generate_secret()
        request.session["totp_setup_secret"] = crypto.encrypt(secret)
    else:
        secret = crypto.decrypt(enc)

    form = TOTPCodeForm(request.POST or None)
    if request.method == "POST" and form.is_valid():
        step = _matching_step(secret, form.cleaned_data["code"])
        if step is not None:
            user.totp_secret_encrypted = crypto.encrypt(secret)
            user.totp_enabled = True
            user.totp_last_used_step = step
            user.save(update_fields=["totp_secret_encrypted", "totp_enabled", "totp_last_used_step"])
            del request.session["totp_setup_secret"]
            log_event(request, "2fa_enabled", username=user.username)
            return _show_new_backup_codes(request, "Two-factor is on")
        form.add_error("code", "That code is not valid. Check your phone's clock and try again.")

    uri = totp.provisioning_uri(secret, user.username, settings.TOTP_ISSUER, settings.TOTP_DIGITS, settings.TOTP_PERIOD)
    qr = segno.make(uri, error="m").svg_data_uri(scale=5, border=2)
    # Secret shown in groups of 4 for manual entry if the QR cannot be scanned.
    groups = [secret[i:i + 4] for i in range(0, len(secret), 4)]
    return render(request, "accounts/setup_2fa.html", {"enabled": False, "qr": qr, "secret": " ".join(groups),
                                                       "secret_groups": groups, "form": form})


def _show_new_backup_codes(request, heading):
    """Replace the user's backup codes. They are shown exactly ONCE; only their hashes are stored."""
    codes = totp.generate_backup_codes(settings.TOTP_BACKUP_CODE_COUNT)
    BackupCode.create_for(request.user, codes)
    return render(request, "accounts/backup_codes.html", {"codes": codes, "heading": heading})


def _confirmed_step(request):
    """SECURITY: re-authentication. The code's time-step if the password AND a current code are right, else None."""
    user, form = request.user, Confirm2FAForm(request.POST)
    if not (form.is_valid() and user.totp_enabled and user.check_password(form.cleaned_data["password"])):
        return None
    return _matching_step(crypto.decrypt(user.totp_secret_encrypted), form.cleaned_data["code"],
                          user.totp_last_used_step)


@login_required
@require_POST
@rate_limit("verify_2fa")
def new_backup_codes(request):
    """For someone who lost or never saved their codes. The old ones stop working."""
    user, step = request.user, _confirmed_step(request)
    if step is None:
        log_event(request, "2fa_codes_refused", username=user.username, severity="warning")
        messages.error(request, "Password or code incorrect. Your old backup codes still work.")
        return redirect("accounts:setup_2fa")
    user.totp_last_used_step = step   # replay protection
    user.save(update_fields=["totp_last_used_step"])
    log_event(request, "2fa_codes_replaced", username=user.username, severity="warning")
    return _show_new_backup_codes(request, "Your new backup codes")


@login_required
@require_POST
def disable_2fa(request):
    """Turning 2FA off needs the password and a current code."""
    user = request.user
    if _confirmed_step(request) is not None:
        user.totp_enabled = False
        user.totp_secret_encrypted = ""
        user.totp_last_used_step = 0
        user.save(update_fields=["totp_enabled", "totp_secret_encrypted", "totp_last_used_step"])
        user.backup_codes.all().delete()
        log_event(request, "2fa_disabled", username=user.username, severity="warning")
        messages.success(request, "Two-factor authentication has been turned off.")
    else:
        log_event(request, "2fa_disable_failed", username=user.username, severity="warning")
        messages.error(request, "Password or code incorrect - two-factor authentication is still on.")
    return redirect("accounts:setup_2fa")


# ---------------------------------------------------------- strength API
@require_POST
@rate_limit("strength_api")
def password_strength_api(request):
    """
    Authoritative strength check for the live meter (debounced by strength.js).

    SECURITY: POST (not GET) so the password never appears in URLs, server
    access logs or browser history; CSRF-protected like every POST; rate
    limited; and the password is never logged or stored.
    """
    try:
        payload = json.loads(request.body or b"{}")
    except ValueError:
        return JsonResponse({"error": "invalid JSON"}, status=400)
    password = str(payload.get("password", ""))[: settings.PASSWORD_MAX_LENGTH]
    user_inputs = [str(payload.get("username", ""))[:30], str(payload.get("email", ""))[:254]]
    if request.user.is_authenticated:
        user_inputs += [request.user.username, request.user.email]
    result = estimate_strength(password, load_wordlist(str(settings.COMMON_PASSWORDS_FILE)), user_inputs,
                               min_length=settings.PASSWORD_MIN_LENGTH, min_score=settings.PASSWORD_MIN_SCORE)
    return JsonResponse(result)
