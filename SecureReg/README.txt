SecureReg - Secure User Registration System
CET324 Advanced Cyber Security
Python 3 + Django 5.2 LTS + PostgreSQL
==========================================================================

1. QUICK START
--------------------------------------------------------------------------
    python -m venv venv
    source venv/bin/activate          (Windows: venv\Scripts\activate)
    pip install -r requirements.txt
    (create the PostgreSQL database and add DB_* to .env - see below)
    python manage.py migrate
    python manage.py createsuperuser  (optional - an admin-role account for the security monitor)
    python manage.py runserver

Open http://127.0.0.1:8000/

Database: install PostgreSQL, then in pgAdmin open the Query Tool on the
"postgres" database and run these one at a time, with your own password:
    CREATE ROLE securereg_user LOGIN CREATEDB PASSWORD 'your-password';
    CREATE DATABASE securereg OWNER securereg_user;
(CREATEDB is only needed to run the tests.) Then add to .env:
    DB_NAME=securereg
    DB_USER=securereg_user
    DB_PASSWORD='your-password'
    DB_HOST=localhost
    DB_PORT=5432
The tables appear in pgAdmin under securereg > Schemas > public > Tables.

On first run, settings.py (python-dotenv) creates a .env file with three
random secrets made by Python's `secrets` module - SECRET_KEY,
PASSWORD_PEPPER and FERNET_KEY - plus DEBUG=True for local development.
.env.example (the template for servers) has DEBUG=False. Keep .env private.
DEBUG is forced off whenever ALLOWED_HOSTS contains anything other than
localhost/127.0.0.1, so debug pages (which list every URL) never reach the
network. Wrong addresses then get the plain "page doesn't exist" page.
If you delete .env after users have registered, their passwords, emails and
2FA secrets can no longer be read or checked, because the pepper and
encryption key are gone.

Pages
    /accounts/register/        public sign-up, normal users only
    /accounts/invite/<token>/  single-use invitation link
    /accounts/signup/          step 1: choose username + password (email fixed, no CAPTCHA)
    /accounts/signup/verify/   step 2: enter the 6-digit code emailed to you -> account created
    /accounts/login/           sign in: password + CAPTCHA, no email code (plus 2FA if turned on)
    /accounts/dashboard/       account overview and recent activity
    /accounts/2fa/             set up / remove two-factor authentication, get new backup codes
    /accounts/password/change/ change password (forgot the current one? an emailed code replaces it)
    /monitoring/dashboard/     admin panel: security monitor (role "admin" only)
    /monitoring/users/         admin: every account, role changes, (de)activate, unlock, reset 2FA, delete
    /monitoring/events/        admin: full audit log with filters
    /monitoring/honeypot/      admin: honeypot settings, hits, blocked IPs
    /admin/, /wp-login.php ... HONEYPOT decoy admin logins (the real admin is DJANGO_ADMIN_URL)
    /secure-admin/             Django admin (path set by DJANGO_ADMIN_URL)

Tests
    python manage.py test      (265 tests across accounts, captcha, monitoring)


2. PROJECT STRUCTURE
--------------------------------------------------------------------------
securereg/settings.py   ALL security settings, each commented with its reason
accounts/
    models.py           custom User (encrypted email, role, lockout, 2FA), PasswordHistory, BackupCode,
                        Invitation
    invites.py          sign-up from an invitation link (session handling)
    forms.py            sign-up / login / 2FA forms (server-side validation)
    validators.py       custom password validators extending Django's
    password_strength.py  pattern-aware strength estimator (zxcvbn-style)
    hashers.py          Argon2id + secret pepper (extends Argon2PasswordHasher)
    backends.py         ModelBackend + account lockout with exponential back-off
    totp.py             RFC 6238 TOTP, written from the RFC (standard library only)
    crypto.py           Fernet field encryption + HMAC-SHA256 blind index
    password_code.py    emailed code in place of a forgotten current password
    mailer.py           sends every email (sign-up code, password code)
    ratelimit.py        per-IP rate limiting decorator
    middleware.py       CSP / security headers, session idle timeout
    views.py, urls.py, admin.py, tests/
captcha/
    generator.py        Pillow rendering: photo grid, text, maths, slider puzzle
    service.py          create / validate challenges (HMAC answers, session-bound,
                        3 attempts, single-use, adaptive difficulty, drag telemetry)
    forms.py            CaptchaField + BotProtectionMixin (honeypot, signed timestamp, CAPTCHA)
    models.py, views.py, urls.py, tests/
monitoring/
    audit.py            log_event(): DB audit trail + JSON log file
    ids.py              intrusion detection rules and automatic IP blocking
    middleware.py       block listed IPs, detect SQLi/XSS/traversal payloads
    views.py            admin-role security dashboard (Chart.js), error pages
    logging_utils.py    JSON log formatter
    utils.py            safe client-IP detection, log sanitising
templates/              base.html + per-app templates (no inline JS/CSS)
static/                 css/style.css, js/theme.js, js/strength.js, js/captcha.js,
                        js/dashboard.js, js/chart.umd.min.js (local copy),
                        fonts/DejaVuSans-Bold.ttf (CAPTCHA font)
data/common_passwords.txt  SecLists 10k most common passwords
logs/                   security.log (JSON lines) and app.log, created at runtime


3. SECURITY CONTROLS - WHAT, WHERE, WHY
--------------------------------------------------------------------------
Built-in Django features used:
  * CSRF middleware, token on every form; CSRF failures logged as events
  * ORM parameterised queries (SQL injection) and template auto-escaping (XSS)
  * Password validators: MinimumLength(12), CommonPassword(10k list),
    UserAttributeSimilarity, Numeric
  * Argon2PasswordHasher (extended), automatic hash upgrade at login
  * login() rotates the session key (session fixation);
    update_session_auth_hash() signs out other sessions after a password change
  * SecurityMiddleware (nosniff, referrer policy, COOP, HSTS/SSL redirect)
  * X-Frame-Options: DENY (clickjacking)
  * Admin, plus the read-only audit log in the admin

Custom extensions:
  Custom user model (accounts/models.py, AUTH_USER_MODEL = "accounts.User")
  * Extends AbstractUser with: email_encrypted, email_index, password_changed_at,
    failed_login_count, locked_until, totp_secret_encrypted, totp_enabled,
    role ("user"/"admin"), last_login_ip (+ lockout_count, totp_last_used_step).
  * Email encrypted at rest with Fernet (AES-128-CBC + HMAC-SHA256). There is
    NO plaintext email column. A `User.email` property encrypts and decrypts it
    transparently.
  * email_index = HMAC-SHA256(key derived from FERNET_KEY, lowercased email):
    a deterministic, keyed "blind index", so the database can enforce UNIQUE
    and look users up by email without storing it in clear.
  * role drives access control: only admins (or superusers) can open the
    security monitor. createsuperuser makes role=admin.
  * Django ORM only, no raw SQL: values are always bound parameters, which
    prevents SQL injection.

  Registration (public, or from an invitation link - accounts/invites.py)
  * Both ways create NORMAL users only. The forms have no role field, extra
    POST values (role=admin, is_staff=1) are ignored, and the account is
    always saved with role "user". Only an admin can promote someone later.
  * Public: anyone can open /accounts/register/ and enter a username, email
    and password, then solve a CAPTCHA. The CAPTCHA is checked before the page
    says whether a username or email is taken. At most 3 sign-ups per hour may
    be started for one email address, so nobody's mailbox can be flooded.
  * Invitation: a single-use link for one email address, made in code with
    Invitation.create_for(). There is no admin page for it: public sign-up
    is the normal way in.
  * The link holds a random 256-bit token; only its SHA-256 is stored, the
    email is encrypted, and it expires after INVITE_TTL_HOURS (48). A new
    invitation to the same address cancels the old link.
    Opening it moves the token into the session and off the URL, and the
    token is masked in the audit log path.
  * The invitee picks a username and password; the email is fixed by the
    invitation. A 6-digit code goes to the same address; entering it creates
    the account and uses up the invitation. There is no automatic sign-in:
    the person is sent to the sign-in page (password + CAPTCHA).
  * No CAPTCHA on the invitation sign-up page: only the holder of the single-use link
    gets there, and the emailed code proves the mailbox. The invisible bot
    checks (hidden honeypot field, 3-second minimum fill time) still run.
  * Username allow-list [A-Za-z0-9_.-], 3-30 characters, case-insensitive unique
    (enforced by a DB constraint). Blocks homoglyph look-alike names.
  * Email normalised to lowercase, unique, and never changeable after the
    account exists (blocked in the model; read-only in the Django admin).
  * Live strength meter, show/hide toggle, "passwords match" indicator,
    generator using crypto.getRandomValues with rejection sampling (no modulo bias).
  * Server re-checks everything; the JavaScript only helps the user.

  Password policy (NIST SP 800-63B style)
  * 12-128 characters. The upper limit prevents hash-DoS.
  * Pattern-aware (zxcvbn-style) strength score >= 60/100, where the score is
    the effective entropy in bits (accounts/password_strength.py):
      - naive entropy = length x log2(pool); pool = lower 26 + upper 26 +
        digits 10 + symbols 33 + other Unicode 100
      - each weak pattern costs only its real entropy: common-list words by
        rank (also after undoing leetspeak), the user's username/email,
        keyboard walks (qwerty, asdf, 1qaz), sequences (abcd, 9876),
        repeats (aaaa, abcabc) and years 1950-2039
      - non-overlapping patterns are chosen greedily, biggest saving first
      - exact common password capped at 5 bits; common word + decoration
        ("Password2024!") capped at 30 bits
      - bands: Very weak <28, Weak <36, Fair <60, Strong <80, Very strong 80+
      - crack times: online rate-limited (100/hour), offline Argon2id
        (1e4/s), offline fast hash on a GPU (1e10/s)
  * Live meter: POST /api/password-strength/ (CSRF protected, rate limited
    60/min, password never in a URL or log), called with a 250 ms debounce.
    Shows bar, label, bits, crack times and - only
    while the password does not meet a requirement - warnings and
    suggestions.
  * Common passwords blocked twice: Django's built-in list (~20k) and our
    SecLists 10k list, which also catches leetspeak ("P@ssw0rd").
  * Username / email (and its parts) may not appear anywhere in the password
    (NoUsernameInPasswordValidator) - Django's similarity check misses
    "MyNameIsAlice!42".
  * No reuse of the current password or the last 5 (compared against stored hashes).
  * All validators are in AUTH_PASSWORD_VALIDATORS, so they run on
    registration, password change, the admin and createsuperuser.
  * Password age (accounts/password_policy.py): expires after 90 days -
    PasswordExpiryMiddleware then lets the user reach only the change page;
    warning banner 14 days before; minimum age 24 hours (stops cycling
    through the history), skipped for a forced change or an emailed code and
    never applied to an admin reset.
  * DEMO_MODE=True in .env (video demonstration only): expiry 3 minutes with
    the banner in the last minute, no minimum age, lockout exactly 1 minute.
    A red banner on every page shows it is on.
  * Optional Have I Been Pwned check using k-anonymity (HIBP_CHECK_ENABLED=1).

  Storage
  * Argon2id, 64 MiB memory, 3 passes, 4 lanes; random salt per hash.
  * Secret PEPPER (HMAC-SHA256) kept in .env, not in the database: a leaked
    database alone cannot be cracked.
  * Email addresses and TOTP secrets encrypted with Fernet (FERNET_KEY in .env).
  * Backup codes and CAPTCHA answers stored only as hashes.

  Authentication
  * One login error for unknown users and wrong passwords (no user
    enumeration) and equal timing. A locked account shows "locked for N
    minutes"; unknown usernames get the same message after the same number of
    tries, so it does not reveal who has an account.
  * Account lockout after 3 wrong passwords in a row: 1 min, 2, 4 ... capped at 1 hour. Lives in
    the auth backend, so it also protects the admin.
  * CAPTCHA on EVERY login and public sign-up (not on invitation sign-up).
  * TOTP 2FA (RFC 6238): QR setup, verified before it is turned on, replay
    protection, 5 tries per login, 8 single-use backup codes. Turning it off
    needs the password and a current code.
  * Backup codes are shown once (Download / Copy buttons). Lost them? The
    Two-factor page makes a new set, again for password + current code; the
    old codes stop working.
  * Open-redirect protection on ?next=. Logout is POST-only.
  * Sessions: HttpOnly, SameSite=Strict, Secure (with HTTPS), 15-minute idle
    timeout, 8-hour absolute lifetime.

  Anti-automation
  * CAPTCHA in a pop-up over the blurred page, opened by "Sign in". Every
    check is a random type; a new one is never the same type as the last.
    The visitor cannot choose one. All built server-side with Pillow and sent
    as base64 JSON from GET /captcha/new/:
      - text: 5 characters (no 0/O/1/l/I), random size/rotation, overlapping,
        noise lines and dots, sine-wave warp
      - math: "7 + 4 x 2 = ?" as a distorted image (precedence applies)
      - grid: 3x3 real photos, "Select all images with bridges". Each photo gets
        a random crop, tilt, mirroring, light and grain. To add a subject, put
        5 or more photos in captcha/photos/<subject>/ (sources: CREDITS.txt).
        LIMIT: modern image-recognition AI can solve photo checks, so the
        rate limits and account lockout matter as much
      - slider: drag the piece into the gap (+/- 6 px); drag telemetry
        (duration, move events, vertical wobble) rejects bot-like drags;
        arrow keys work too
  * A wrong answer keeps the same check on screen; a new one comes after 3
    wrong answers, after 2 minutes, or with the
    arrow button, which appears after 2 wrong answers.
  * Challenge record: 128-bit random id, HMAC of the answer (never
    plaintext), 2-minute expiry, max 3 attempts, single-use; the id must be
    in the visitor's session.
  * Adaptive difficulty after 2 failures (7 characters, more noise, decoy
    hole on the slider).
  * Accessible: alt text, ARIA toggle buttons / slider, full keyboard
    support; Text and Maths work without JavaScript.
  * Honeypot field (bots get blocked) and signed minimum fill time (3 seconds).
  * Rate limits per IP: login 10/min, register 5/min, 2FA 5/min, others too
    (HTTP 429 with Retry-After).

  Monitoring and intrusion detection
  * Every security event goes to the SecurityEvent table and to
    logs/security.log as JSON. Secrets are redacted, CR/LF stripped (stops log
    injection), and files rotate.
  * IDS rules: brute force (15 failures/10 min/IP), credential stuffing
    (5 usernames/IP), distributed attack on one account (5 IPs), repeated
    SQLi/XSS/traversal probes, honeypot. Offending IPs are blocked for 30 minutes.
  * X-Forwarded-For is trusted only with TRUSTED_PROXY_COUNT (stops IP spoofing).
  * Admin-role dashboard: 24-hour stats, Chart.js charts (served locally, no CDN),
    top failing IPs, blocked IPs with unblock, recent events. Non-admin
    access attempts are logged. Each figure there and on
    the Honeypot page links to the events behind it; figures on the Users page
    link to those accounts, and usernames in the logs to that person's page.
  * My account shows when the account was created, the last and previous
    sign-in, when the password was changed and when it expires. Change
    password and Two-factor open from here, not from the top bar.
  * Users see their own recent account activity on their dashboard, with a
    warning if wrong passwords were entered in the last 24 hours. Admins see
    the same count, and when a lock ends, on the Users page (locked accounts
    first) and under "Locked accounts" on the Security monitor, with Unlock.

  User interface ("Checkpoint" design)
  * Light and dark mode: moon / sun button on every page (static/js/theme.js).
    Follows the computer's setting until the person chooses.
  * Sign-up / sign-in pages: split screen with a checkpoint rail that lights
    up live as each defence is passed (static/js/rail.js).
  * Admin panel: sidebar layout; Security monitor and Honeypot pages are
    LIVE - new events stream into the feed and the figures update every
    4 s (static/js/live.js polling /monitoring/api/live/). Live polling is
    sent with "X-Live-Poll: 1" and does not count as activity, so the
    15-minute idle sign-out still works on an unattended admin screen.
    The feed is built with textContent only (attacker-chosen usernames
    cannot inject HTML).
  * Fonts: Inter and IBM Plex Mono (SIL Open Font License, OFL.txt in static/fonts/),
    self-hosted because the CSP allows fonts only from 'self'.
  * Still no inline scripts or styles anywhere (strict CSP).

  Role-based access control (accounts/permissions.py)
  * One table maps each role to permissions; every protected view asks for a
    permission (permission_required), checked on the server on every request.
      user : account.view_own, account.change_own
      admin: + monitor.view, users.view_all, users.manage, events.view_all,
               ips.manage, honeypot.manage
  * Admins see every account (incl. decrypted email) and every event, but
    never secrets: password hashes, 2FA secrets and backup codes are not shown.
  * Viewing a user's details is itself logged (admin_viewed_user); every
    change is logged (admin_user_action). Admins cannot change their own
    account, and the last active admin cannot be demoted or deactivated.
  * Refused access: 403 + "unauthorised_dashboard_access" event.

  Honeypot (monitoring/honeypot.py, settings on /monitoring/honeypot/)
  * Form trap: hidden "website" field on sign-up/login (can be switched off).
  * Fake admin login pages at paths scanners try (/admin/, /wp-login.php,
    /phpmyadmin/ ...; editable). Visits are logged; a login attempt is
    logged with the username tried (never the password) and blocks the IP
    (IDS rule R6, block length set by the admin). Plain visits block only
    after N visits, and the decoy form is CSRF-protected, so a malicious
    site cannot get innocent visitors blocked. Real paths of the site cannot
    be made into traps. A signed-in admin testing a decoy is never blocked.
  * Honeypot and IDS records are admin-only: they are excluded from a user's
    own "Recent activity", even when an attacker tried that user's name.
  * Locked yourself out anyway?  python manage.py unblock_ip 127.0.0.1
  * Old events: python manage.py prune_events  (keeps 180 days and every critical
    event; there is deliberately no button for this in the admin panel)

  Email verification at sign-up (accounts/email_otp.py)
  * The account is created ONLY after the 6-digit code emailed to the given
    address is entered, so nobody can register with someone else's email.
  * Until then the validated details sit in the server-side session,
    Fernet-encrypted; the password is already an Argon2id hash there.
  * Code from `secrets`; only an HMAC of it is stored (per-code nonce,
    constant-time compare). 10-minute expiry, 5 wrong tries cancel the
    sign-up, single use, bound to the browser session.
  * "Send a new code": 60 s cooldown, at most 3, old code stops working;
    verify/resend endpoints are rate limited. Pending sign-ups expire after
    30 minutes. Events: registration_otp_sent, email_otp_failed,
    email_verified, registration_otp_send_failed.
  * Sending real email (Gmail): put in .env
        EMAIL_HOST_USER=youraddress@gmail.com
        EMAIL_HOST_PASSWORD=<16-character Gmail app password>
    (Google account -> Security -> 2-Step Verification -> App passwords).
    Without these, the email is printed in the runserver terminal.

  Forgotten current password (accounts/password_code.py)
  * On the change-password page a signed-in user can have a 6-digit code sent
    to the registered address and type it in place of the current password. A
    hijacked session alone is still not enough: the mailbox is needed too.
  * Only an HMAC of the code is stored, bound to the account and session.
    10-minute expiry, 5 wrong tries, single use, at most 3 emails per hour per
    account. The strength and history rules still apply; the 24-hour minimum
    age is skipped, because someone who forgot the password cannot wait.
  * Events: password_code_sent, password_code_send_failed,
    password_code_limit; password_changed records which method was used.

  HTTP hardening
  * Strict CSP: no 'unsafe-inline'; all JS and CSS are external files from 'self'.
  * Permissions-Policy, CORP, no-store on HTML pages, 64 KB request limit,
    DEBUG off by default, generic error pages, ALLOWED_HOSTS.


4. PRODUCTION NOTES
--------------------------------------------------------------------------
  * Set USE_HTTPS=1 behind TLS: Secure cookies, HSTS and the HTTPS redirect.
    With that set, `python manage.py check --deploy` reports no warnings.
  * Run with gunicorn/uwsgi, `python manage.py collectstatic`, and use Redis
    for the cache so rate limits are shared between worker processes.
  * Store the .env secrets in a secrets manager. Back up the pepper and the
    encryption key: without them, passwords and 2FA secrets cannot be verified.
  * The Django admin uses a few inline styles that the strict CSP blocks, so
    a few admin widgets look plain. This is cosmetic only.
