"""
securereg/settings.py - Django settings for SecureReg.

Every security-relevant setting is in this file and commented with the
reason for it, so the whole security posture can be reviewed in one place.

Secrets are NEVER hard-coded. They come from environment variables or the
.env file (see .env.example). On first run, missing secrets are generated
with a CSPRNG and written to .env so `python manage.py runserver` just works.
"""
import base64
import os
import secrets
import sys
from datetime import timedelta
from pathlib import Path

from dotenv import load_dotenv

BASE_DIR = Path(__file__).resolve().parent.parent
ENV_FILE = BASE_DIR / ".env"


# --------------------------------------------------------------------------
# Secrets bootstrap
# --------------------------------------------------------------------------
def _bootstrap_secrets():
    """
    Load .env (python-dotenv) and generate any missing secret.

    SECURITY:
    - A hard-coded SECRET_KEY ends up in git history and is shared by every
      copy of the project; anyone who knows it can forge session cookies,
      password-reset tokens and other signed values.
    - Values are generated with the `secrets` module (the OS CSPRNG), never
      `random`, which is predictable.
    - .env is listed in .gitignore and created with 0600 (owner-only) perms.
    - Real environment variables take precedence over .env (load_dotenv does
      not override), so production can inject secrets from a vault.
    """
    first_run = not ENV_FILE.exists()
    load_dotenv(ENV_FILE)
    needed = {
        # Signs sessions, CSRF tokens, CAPTCHA timestamps.
        "SECRET_KEY": lambda: secrets.token_urlsafe(50),
        # Mixed into every password hash; stored apart from the database.
        "PASSWORD_PEPPER": lambda: secrets.token_hex(32),
        # Fernet key = 32 random bytes, url-safe base64 (the format Fernet requires).
        "FERNET_KEY": lambda: base64.urlsafe_b64encode(secrets.token_bytes(32)).decode(),
    }
    missing = {k: gen() for k, gen in needed.items() if not os.environ.get(k)}
    if missing:
        fd = os.open(ENV_FILE, os.O_WRONLY | os.O_CREAT | os.O_APPEND, 0o600)
        with os.fdopen(fd, "a", encoding="utf-8") as fh:
            fh.write("\n# Auto-generated secrets - keep private, never commit\n")
            for k, v in missing.items():
                fh.write(f"{k}={v}\n")
                os.environ[k] = v
            if first_run and "DEBUG" not in os.environ:
                # A .env created automatically is a developer's local copy:
                # DEBUG on. .env.example (the template for servers) has DEBUG=False.
                fh.write("DEBUG=True\n")
                os.environ["DEBUG"] = "True"


_bootstrap_secrets()


def env_bool(name, default=False):
    return os.environ.get(name, str(default)).strip().lower() in ("1", "true", "yes", "on")


SECRET_KEY = os.environ["SECRET_KEY"]
PASSWORD_PEPPER = os.environ["PASSWORD_PEPPER"]
FERNET_KEY = os.environ["FERNET_KEY"]

# SECURITY: DEBUG=True shows stack traces, settings and SQL to anyone who
# triggers an error. If DEBUG is not set at all it is OFF (fail safe).
DEBUG = env_bool("DEBUG", False)

# SECURITY: Host-header allow-list - prevents Host header poisoning
# (e.g. poisoned password-reset links, cache poisoning).
ALLOWED_HOSTS = [h.strip() for h in os.environ.get("ALLOWED_HOSTS", "localhost,127.0.0.1").split(",") if h.strip()]

# SECURITY: DEBUG pages list every URL of the site and show tracebacks. They are
# acceptable only while the site can be reached from this machine alone. As
# soon as ALLOWED_HOSTS lets other machines in (a network IP or a domain),
# DEBUG is forced off, even if .env says DEBUG=True.
_LOCAL_HOSTS = {"localhost", "127.0.0.1", "::1", "[::1]"}
if DEBUG and not set(ALLOWED_HOSTS) <= _LOCAL_HOSTS:
    import warnings
    warnings.warn("DEBUG forced off: ALLOWED_HOSTS includes non-local hosts "
                  f"({', '.join(sorted(set(ALLOWED_HOSTS) - _LOCAL_HOSTS))}).", stacklevel=1)
    DEBUG = False

# HTTPS-only features. Off for local `runserver` (plain HTTP), on in production.
USE_HTTPS = env_bool("USE_HTTPS", False)


# --------------------------------------------------------------------------
# Applications & middleware
# --------------------------------------------------------------------------
INSTALLED_APPS = [
    "django.contrib.admin",
    "django.contrib.auth",
    "django.contrib.contenttypes",
    "django.contrib.sessions",
    "django.contrib.messages",
    "django.contrib.staticfiles",
    "accounts",
    "captcha",
    "monitoring",
]

# SECURITY: order matters. Blocked IPs are rejected as early as possible,
# before sessions or the database are touched for them.
MIDDLEWARE = [
    "django.middleware.security.SecurityMiddleware",          # HSTS, nosniff, referrer, COOP, SSL redirect
    "whitenoise.middleware.WhiteNoiseMiddleware",             # serve static files without DEBUG
    "monitoring.middleware.IntrusionDetectionMiddleware",     # IP block-list + attack signature detection
    "accounts.middleware.SecurityHeadersMiddleware",          # CSP, Permissions-Policy, no-store
    "django.contrib.sessions.middleware.SessionMiddleware",
    "django.middleware.common.CommonMiddleware",
    "django.middleware.csrf.CsrfViewMiddleware",              # built-in CSRF protection on every POST
    "django.contrib.auth.middleware.AuthenticationMiddleware",
    "django.contrib.messages.middleware.MessageMiddleware",
    "monitoring.honeypot.HoneypotMiddleware",                 # decoy admin login pages (admin-configurable)
    "accounts.middleware.SessionIdleTimeoutMiddleware",       # log out idle sessions
    "accounts.middleware.PasswordExpiryMiddleware",           # expired password -> forced change page
    "django.middleware.clickjacking.XFrameOptionsMiddleware", # X-Frame-Options: DENY
]

ROOT_URLCONF = "securereg.urls"
WSGI_APPLICATION = "securereg.wsgi.application"

TEMPLATES = [
    {
        "BACKEND": "django.template.backends.django.DjangoTemplates",
        "DIRS": [BASE_DIR / "templates"],
        "APP_DIRS": True,
        "OPTIONS": {
            # SECURITY: Django auto-escapes all template variables, which is the
            # primary defence against stored/reflected XSS. We never use |safe
            # on user-controlled data.
            "context_processors": [
                "django.template.context_processors.request",
                "django.contrib.auth.context_processors.auth",
                "django.contrib.messages.context_processors.messages",
                "accounts.context_processors.password_policy_context",   # expiry banner, demo flag
            ],
        },
    },
]

DATABASES = {
    "default": {
        "ENGINE": "django.db.backends.sqlite3",
        "NAME": BASE_DIR / "db.sqlite3",
        # The Django ORM always uses parameterised queries -> no SQL injection.
    }
}

# SECURITY: a custom user model lets us store lockout counters, 2FA state and
# enforce case-insensitive unique usernames. It must be set before the first
# migration.
AUTH_USER_MODEL = "accounts.User"

# Built-in auth backend extended with account lockout.
AUTHENTICATION_BACKENDS = ["accounts.backends.LockoutModelBackend"]

LOGIN_URL = "accounts:login"
LOGIN_REDIRECT_URL = "accounts:dashboard"
LOGOUT_REDIRECT_URL = "accounts:login"


# --------------------------------------------------------------------------
# Password hashing
# --------------------------------------------------------------------------
# SECURITY: the FIRST hasher is used for new passwords. Hashes made by any
# hasher further down the list are still accepted at login and Django then
# upgrades them automatically to the first one (transparent migration).
PASSWORD_HASHERS = [
    "accounts.hashers.PepperedArgon2PasswordHasher",   # Argon2id + secret pepper (custom)
    "django.contrib.auth.hashers.Argon2PasswordHasher",
    "django.contrib.auth.hashers.PBKDF2PasswordHasher",
]

# Argon2id cost parameters (used by the custom hasher). Above the OWASP
# minimum (m=19 MiB, t=2, p=1). Tune with `python benchmark.py`.
ARGON2_TIME_COST = 3
ARGON2_MEMORY_COST = 64 * 1024   # KiB = 64 MiB
ARGON2_PARALLELISM = 4

# Test runs only: cheap hashing so the suite finishes quickly. Never applies
# to `runserver` or production.
TESTING = len(sys.argv) > 1 and sys.argv[1] == "test"
if TESTING:
    ARGON2_TIME_COST, ARGON2_MEMORY_COST, ARGON2_PARALLELISM = 1, 1024, 1


# --------------------------------------------------------------------------
# Password policy (Django validators + custom ones)
# --------------------------------------------------------------------------
# SECURITY: follows NIST SP 800-63B - length + blocklist + strength estimate
# instead of arbitrary composition rules that users satisfy with "Password1!".
PASSWORD_MIN_LENGTH = 12
PASSWORD_MAX_LENGTH = 128         # prevents hash-DoS with huge inputs
PASSWORD_MIN_SCORE = 60           # 0-100 score (= effective bits) from accounts/password_strength.py; 60 = "Strong"
PASSWORD_HISTORY_COUNT = 5        # cannot reuse the current password or any of the last 5
# Password age (accounts/password_policy.py, PasswordExpiryMiddleware).
PASSWORD_MAX_AGE = timedelta(days=90)         # then a forced change
PASSWORD_EXPIRY_WARNING = timedelta(days=14)  # banner this long before expiry
PASSWORD_MIN_AGE = timedelta(hours=24)        # stops cycling through the history to reuse an old password
COMMON_PASSWORDS_FILE = BASE_DIR / "data" / "common_passwords.txt"
HIBP_CHECK_ENABLED = env_bool("HIBP_CHECK_ENABLED", False)   # Have I Been Pwned k-anonymity check (needs internet)

# These run on EVERY password set through Django: registration
# (InviteSignupForm.clean -> validate_password), password change
# (PasswordChangeForm), the admin and `createsuperuser`. The browser meter
# is only a preview - the server always re-validates here.
AUTH_PASSWORD_VALIDATORS = [
    # --- Django built-ins ---
    {"NAME": "django.contrib.auth.password_validation.UserAttributeSimilarityValidator",
     "OPTIONS": {"user_attributes": ("username", "email"), "max_similarity": 0.6}},
    {"NAME": "django.contrib.auth.password_validation.MinimumLengthValidator",
     "OPTIONS": {"min_length": PASSWORD_MIN_LENGTH}},
    # Django's own list (~20k common passwords, shipped with Django).
    {"NAME": "django.contrib.auth.password_validation.CommonPasswordValidator"},
    {"NAME": "django.contrib.auth.password_validation.NumericPasswordValidator"},
    # --- Custom extensions (accounts/validators.py) ---
    {"NAME": "accounts.validators.MaximumLengthValidator",
     "OPTIONS": {"max_length": PASSWORD_MAX_LENGTH}},
    # Our 10k SecLists list, leetspeak-aware.
    {"NAME": "accounts.validators.CommonPasswordValidator",
     "OPTIONS": {"password_list_path": COMMON_PASSWORDS_FILE}},
    {"NAME": "accounts.validators.NoUsernameInPasswordValidator"},
    {"NAME": "accounts.validators.EntropyStrengthValidator",
     "OPTIONS": {"min_score": PASSWORD_MIN_SCORE}},
    {"NAME": "accounts.validators.PasswordHistoryValidator",
     "OPTIONS": {"history_count": PASSWORD_HISTORY_COUNT}},
    {"NAME": "accounts.validators.BreachedPasswordValidator"},
]


# --------------------------------------------------------------------------
# Account lockout, rate limiting, intrusion detection
# --------------------------------------------------------------------------
LOCKOUT_THRESHOLD = 5             # failed logins before the account locks
LOCKOUT_BASE_SECONDS = 60         # 1 min, doubling each time (exponential back-off)
LOCKOUT_MAX_SECONDS = 60 * 60     # capped so attackers cannot lock a user out forever

# --------------------------------------------------------------------------
# DEMO_MODE (DEMO_MODE=True in .env) - short timings for a video demonstration
# --------------------------------------------------------------------------
# Passwords expire after 3 minutes (banner in the last minute), can be changed
# again at once, and a lockout lasts exactly 1 minute (no exponential growth).
# NEVER enable on a real deployment - a red banner on every page says it is on.
DEMO_MODE = env_bool("DEMO_MODE", False)
if DEMO_MODE:
    PASSWORD_MAX_AGE = timedelta(minutes=3)
    PASSWORD_EXPIRY_WARNING = timedelta(minutes=1)
    PASSWORD_MIN_AGE = timedelta(0)
    LOCKOUT_BASE_SECONDS = LOCKOUT_MAX_SECONDS = 60

# (max requests, window seconds) per client IP, per action.
RATE_LIMITS = {
    "login": (10, 60),
    "register": (5, 60),           # the invitation sign-up form
    "invite_link": (20, 60),       # opening invitation links
    "send_invite": (10, 60),       # admin sending invitations
    "verify_2fa": (5, 60),
    "verify_email": (10, 60),
    "resend_otp": (3, 60),
    "change_password": (5, 60),
    "captcha": (30, 60),
    "strength_api": (60, 60),
}

# Intrusion detection thresholds (monitoring/ids.py).
IDS_WINDOW_SECONDS = 10 * 60
IDS_BRUTE_FORCE_THRESHOLD = 15        # failed logins from one IP in the window
IDS_STUFFING_USERNAME_THRESHOLD = 5   # distinct usernames tried from one IP
IDS_DISTRIBUTED_IP_THRESHOLD = 5      # distinct IPs attacking one username
IDS_BLOCK_SECONDS = 30 * 60           # automatic IP block duration
IDS_SIGNATURE_BLOCK_THRESHOLD = 5     # SQLi/XSS probes from one IP before blocking

# SECURITY: X-Forwarded-For is attacker-controlled unless a trusted proxy
# sets it. Default 0 = use REMOTE_ADDR only, so attackers cannot spoof their
# IP to dodge rate limits or frame someone else.
TRUSTED_PROXY_COUNT = int(os.environ.get("TRUSTED_PROXY_COUNT", "0"))

# Rate limit counters live in Django's cache. LocMem is fine for a single
# process; switch to Redis/Memcached when running multiple workers.
CACHES = {"default": {"BACKEND": "django.core.cache.backends.locmem.LocMemCache", "LOCATION": "securereg"}}


# --------------------------------------------------------------------------
# CAPTCHA
# --------------------------------------------------------------------------
CAPTCHA_DEFAULT_TYPE = "text"         # text | math | grid | slider (users switch with tabs)
CAPTCHA_LENGTH = 5                    # characters in a text challenge
CAPTCHA_HARD_LENGTH = 7               # ...after CAPTCHA_HARD_AFTER_FAILURES failures (also noisier)
CAPTCHA_HARD_AFTER_FAILURES = 2       # adaptive difficulty, counted per session
CAPTCHA_TTL_SECONDS = 120             # a challenge expires after 2 minutes
CAPTCHA_MAX_ATTEMPTS = 3              # wrong answers before a challenge is burned
CAPTCHA_SLIDER_TOLERANCE = 6          # px either side of the gap
CAPTCHA_SLIDER_MIN_DRAG_MS = 250      # faster than this is not a human drag
CAPTCHA_SLIDER_MIN_MOVES = 5          # pointer-move events during the drag
CAPTCHA_FONT = BASE_DIR / "static" / "fonts" / "DejaVuSans-Bold.ttf"
FORM_MIN_FILL_SECONDS = 3             # bots submit forms faster than any human


# --------------------------------------------------------------------------
# Email verification at sign-up (accounts/email_otp.py)
# --------------------------------------------------------------------------
EMAIL_OTP_LENGTH = 6
EMAIL_OTP_TTL_SECONDS = 10 * 60             # a code works for 10 minutes
EMAIL_OTP_MAX_ATTEMPTS = 5                  # wrong codes before the sign-up is discarded
EMAIL_OTP_RESEND_COOLDOWN_SECONDS = 60      # wait between "Send a new code"
EMAIL_OTP_MAX_RESENDS = 3                   # stops the form being used to spam a mailbox
PENDING_REGISTRATION_TTL_SECONDS = 30 * 60  # unverified sign-ups are forgotten after 30 min

# Sign-up is by admin invitation only (accounts.models.Invitation).
INVITE_TTL_HOURS = 48                       # an invitation link works for 2 days, once

# Outgoing email. With EMAIL_HOST_USER + EMAIL_HOST_PASSWORD in .env, mail is
# sent through Gmail's SMTP server (STARTTLS on port 587). The password must
# be a Gmail APP PASSWORD (Google account -> Security -> 2-Step Verification
# -> App passwords), never the normal Gmail password.
# Without them, emails are printed in the runserver terminal instead.
EMAIL_HOST_USER = os.environ.get("EMAIL_HOST_USER", "").strip()
EMAIL_HOST_PASSWORD = os.environ.get("EMAIL_HOST_PASSWORD", "").replace(" ", "")
if EMAIL_HOST_USER and EMAIL_HOST_PASSWORD:
    EMAIL_BACKEND = "django.core.mail.backends.smtp.EmailBackend"
    EMAIL_HOST = os.environ.get("EMAIL_HOST", "smtp.gmail.com")
    EMAIL_PORT = int(os.environ.get("EMAIL_PORT", "587"))
    EMAIL_USE_TLS = True          # SECURITY: encrypt the connection to the mail server
    EMAIL_TIMEOUT = 15            # never hang a request on a slow mail server
    DEFAULT_FROM_EMAIL = f"SecureReg <{EMAIL_HOST_USER}>"
else:
    EMAIL_BACKEND = "django.core.mail.backends.console.EmailBackend"
    DEFAULT_FROM_EMAIL = "SecureReg <no-reply@securereg.local>"


# --------------------------------------------------------------------------
# Two-factor authentication (TOTP, RFC 6238)
# --------------------------------------------------------------------------
TOTP_ISSUER = "SecureReg"
TOTP_DIGITS = 6
TOTP_PERIOD = 30
TOTP_VALID_WINDOW = 1                 # accept +/- one 30 s step of clock drift
TOTP_BACKUP_CODE_COUNT = 8
PENDING_2FA_TTL_SECONDS = 300         # password-verified-but-no-2FA state expires


# --------------------------------------------------------------------------
# Sessions & cookies
# --------------------------------------------------------------------------
SESSION_COOKIE_NAME = "securereg_sid"     # do not advertise the framework
SESSION_COOKIE_HTTPONLY = True            # JavaScript (and therefore XSS) cannot read it
SESSION_COOKIE_SAMESITE = "Strict"        # not sent on cross-site requests (CSRF defence-in-depth)
SESSION_COOKIE_SECURE = USE_HTTPS         # only sent over HTTPS in production
SESSION_COOKIE_AGE = 8 * 60 * 60          # absolute lifetime: 8 hours
SESSION_EXPIRE_AT_BROWSER_CLOSE = True
SESSION_IDLE_TIMEOUT_SECONDS = 15 * 60    # idle timeout (accounts/middleware.py)

CSRF_COOKIE_HTTPONLY = True               # JS reads the token from the page, never the cookie
CSRF_COOKIE_SAMESITE = "Strict"
CSRF_COOKIE_SECURE = USE_HTTPS
CSRF_FAILURE_VIEW = "monitoring.views.csrf_failure"   # log CSRF failures as security events


# --------------------------------------------------------------------------
# HTTP security headers (SecurityMiddleware + custom middleware)
# --------------------------------------------------------------------------
SECURE_CONTENT_TYPE_NOSNIFF = True            # stop MIME sniffing of uploads/responses
SECURE_REFERRER_POLICY = "same-origin"        # do not leak URLs to other sites
SECURE_CROSS_ORIGIN_OPENER_POLICY = "same-origin"
X_FRAME_OPTIONS = "DENY"                      # clickjacking protection
SECURE_SSL_REDIRECT = USE_HTTPS
SECURE_HSTS_SECONDS = 31536000 if USE_HTTPS else 0   # force HTTPS for a year
SECURE_HSTS_INCLUDE_SUBDOMAINS = USE_HTTPS
SECURE_HSTS_PRELOAD = USE_HTTPS

# SECURITY: strict Content-Security-Policy. No 'unsafe-inline', so injected
# <script> tags and inline event handlers will not execute. All JS and CSS
# are external files served from our own origin (Chart.js is stored locally,
# no CDN - a compromised CDN could otherwise serve malicious code).
CONTENT_SECURITY_POLICY = (
    "default-src 'self'; script-src 'self'; style-src 'self'; img-src 'self' data:; "
    "font-src 'self'; connect-src 'self'; object-src 'none'; base-uri 'none'; "
    "form-action 'self'; frame-ancestors 'none'"
)
PERMISSIONS_POLICY = "camera=(), microphone=(), geolocation=(), payment=(), usb=()"

DATA_UPLOAD_MAX_MEMORY_SIZE = 64 * 1024       # 64 KB request bodies - stops large-body DoS
DATA_UPLOAD_MAX_NUMBER_FIELDS = 50

# SECURITY: the admin lives at a configurable path - not real security on its
# own, but it removes it from automated scans of /admin/.
ADMIN_URL = os.environ.get("DJANGO_ADMIN_URL", "secure-admin/")


# --------------------------------------------------------------------------
# Static files, i18n
# --------------------------------------------------------------------------
STATIC_URL = "static/"
STATICFILES_DIRS = [BASE_DIR / "static"]
STATIC_ROOT = BASE_DIR / "staticfiles"
STATIC_ROOT.mkdir(exist_ok=True)              # used by `collectstatic` in production
WHITENOISE_USE_FINDERS = True                 # serve straight from static/ - no collectstatic needed
STORAGES = {
    "default": {"BACKEND": "django.core.files.storage.FileSystemStorage"},
    # ?v=<mtime> on every static URL so browsers never run stale JS/CSS (securereg/storage.py)
    "staticfiles": {"BACKEND": "securereg.storage.VersionedStaticFilesStorage"},
}
WHITENOISE_AUTOREFRESH = DEBUG

LANGUAGE_CODE = "en-gb"
TIME_ZONE = "Europe/London"
USE_I18N = True
USE_TZ = True
DEFAULT_AUTO_FIELD = "django.db.models.BigAutoField"


# --------------------------------------------------------------------------
# Logging - security events go to logs/security.log as JSON lines
# --------------------------------------------------------------------------
LOG_DIR = BASE_DIR / "logs"
LOG_DIR.mkdir(exist_ok=True)

# Security events older than this are removed by `python manage.py prune_events` (critical ones kept).
EVENT_RETENTION_DAYS = 180

LOGGING = {
    "version": 1,
    "disable_existing_loggers": False,
    "formatters": {
        "json": {"()": "monitoring.logging_utils.JsonFormatter"},
        "plain": {"format": "%(asctime)s %(levelname)s %(name)s %(message)s"},
    },
    "handlers": {
        # SECURITY: rotating files cap disk usage, so log flooding cannot fill the disk.
        "security_file": {
            "class": "logging.handlers.RotatingFileHandler",
            "filename": LOG_DIR / "security.log",
            "maxBytes": 5 * 1024 * 1024, "backupCount": 5,
            "formatter": "json", "encoding": "utf-8",
        },
        "app_file": {
            "class": "logging.handlers.RotatingFileHandler",
            "filename": LOG_DIR / "app.log",
            "maxBytes": 5 * 1024 * 1024, "backupCount": 3,
            "formatter": "plain", "encoding": "utf-8",
        },
        "console": {"class": "logging.StreamHandler", "formatter": "plain"},
    },
    "loggers": {
        "security": {"handlers": ["security_file", "console"], "level": "INFO", "propagate": False},
        "django.security": {"handlers": ["security_file", "console"], "level": "WARNING", "propagate": False},
        "django": {"handlers": ["app_file", "console"], "level": "WARNING"},
    },
}
