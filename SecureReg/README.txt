==========================================================================
  SecureReg - Secure User Registration System
  Module:  CET324 Advanced Cyber Security
  Built with Python 3, Django 5.2 LTS and PostgreSQL
==========================================================================

CONTENTS
  1. What this project is
  2. How to run it
  3. A 10-minute tour (what to try, and what you should see)
  4. Security features: the threat, the defence, the code
  5. How each feature works
  6. Pages
  7. Project files
  8. Automated tests
  9. Known limits, and using it on a real server
 10. Useful commands and common problems
 11. Short glossary


==========================================================================
1. WHAT THIS PROJECT IS
==========================================================================
SecureReg is a website where people create an account and sign in safely.
It also has an admin panel that shows attacks as they happen.

The main idea is "defence in depth": there are many layers, so if one
fails, the next one still protects the account.

  SIGN-UP   details -> CAPTCHA -> 6-digit code by email -> account created
  SIGN-IN   password -> CAPTCHA -> phone code (if turned on) -> My account

There are two roles:
  User    sees and changes only their own account.
  Admin   also sees the security monitor, all users, the event log and
          the honeypot. Nobody can sign up as an admin.


==========================================================================
2. HOW TO RUN IT
==========================================================================
You need Python 3 and PostgreSQL. Run every command in this folder (the
one that contains manage.py).

STEP 1 - Install the Python packages
    python -m venv venv
    venv\Scripts\activate             (Mac/Linux: source venv/bin/activate)
    pip install -r requirements.txt

STEP 2 - Create the database
    In pgAdmin, open the Query Tool on the "postgres" database. Run these
    two lines one at a time, with a password of your own:

    CREATE ROLE securereg_user LOGIN CREATEDB PASSWORD 'your-password';
    CREATE DATABASE securereg OWNER securereg_user;

    (CREATEDB is only needed to run the automated tests.)

STEP 3 - Tell the project about the database
    Make a new text file called .env in this folder, containing:

    DB_NAME=securereg
    DB_USER=securereg_user
    DB_PASSWORD='your-password'
    DB_HOST=localhost
    DB_PORT=5432

    The secret keys are created and added to .env automatically the first
    time the project runs. .env.example lists every other setting.

STEP 4 - Create the tables and an admin account
    python manage.py migrate
    python manage.py createsuperuser

STEP 5 - Start the website
    python manage.py runserver

    Open http://127.0.0.1:8000/ and sign in with the admin account, or
    choose "Create an account" to make a normal one.

WHERE ARE THE EMAILS?
    With no email settings, each email (including the 6-digit code) is
    printed in the terminal that is running the website. To send real
    email through Gmail, add these to .env:
        EMAIL_HOST_USER=youraddress@gmail.com
        EMAIL_HOST_PASSWORD=16-character Gmail app password
    (Google account > Security > 2-Step Verification > App passwords)


==========================================================================
3. A 10-MINUTE TOUR
==========================================================================
Tip: use two browsers, one signed in as the admin and one as a visitor.
Keep the admin's Security monitor open to watch events arrive live.

 1. WEAK PASSWORD
    Do:   On "Create an account", type Password2024!
    See:  The strength meter rates it as weak and the form refuses it.

 2. EMAIL CHECK
    Do:   Sign up with a strong password.
    See:  A CAPTCHA, then a page asking for the emailed 6-digit code.
          The account does not exist until the code is correct.

 3. ACCOUNT LOCK
    Do:   Enter the wrong password for that account 3 times.
    See:  "Locked" with the waiting time. The admin sees the account
          under Locked accounts and can unlock it.

 4. TWO-FACTOR SIGN-IN
    Do:   My account > Turn on (two-factor). Scan the QR code with an
          authenticator app and type the 6-digit code.
    See:  8 backup codes to save. The next sign-in also asks for a code.

 5. ACCESS CONTROL
    Do:   As a normal user, open /monitoring/dashboard/
    See:  Access is refused (403), and the admin sees the attempt.

 6. FAKE ADMIN PAGE (HONEYPOT)
    Do:   As a visitor, open /admin/
    See:  A convincing but fake login page. The visit is logged.
          NOTE: open it only once. 3 visits, or one login attempt there,
          block your address (section 10 shows how to unblock it).

 7. ATTACK DETECTION
    Do:   Open this address once:
          http://127.0.0.1:8000/accounts/login/?q=' OR 1=1 --
    See:  Nothing breaks. The admin sees an SQL injection attempt.
          NOTE: 5 attempts block your address for 30 minutes.

 8. ENCRYPTED DATA
    Do:   In pgAdmin, open the accounts_user table.
    See:  Emails are encrypted and passwords are Argon2id hashes.

SHORT TIMINGS FOR A DEMONSTRATION
    Put DEMO_MODE=True in .env and restart. Passwords then expire after
    3 minutes and every lock lasts 1 minute. A red banner shows it is on.
    Without it, a password cannot be changed again for 24 hours.


==========================================================================
4. SECURITY FEATURES: THE THREAT, THE DEFENCE, THE CODE
==========================================================================
THREAT                      DEFENCE                      WHERE IN THE CODE
--------------------------  ---------------------------  --------------------------
Weak passwords              Strength score, word list    accounts/password_strength.py
                                                         accounts/validators.py
Stolen database             Argon2id + secret pepper     accounts/hashers.py
                            Encrypted email, 2FA keys    accounts/crypto.py
Password guessing           Lock after 3 wrong tries     accounts/backends.py
                            Limit on requests per IP     accounts/ratelimit.py
Stolen password             Two-factor sign-in (TOTP)    accounts/totp.py
Bots                        4 CAPTCHA types              captcha/
                            Hidden field, time check     captcha/forms.py
Fake email addresses        6-digit emailed code         accounts/email_otp.py
Old or reused passwords     90-day expiry, last 5 kept   accounts/password_policy.py
Finding who has an account  Same message for everyone    accounts/backends.py
Users opening admin pages   Role permissions             accounts/permissions.py
SQL injection               Django ORM only, no raw SQL  all models and views
Cross-site scripting (XSS)  Auto-escaping, strict CSP    accounts/middleware.py
Cross-site requests (CSRF)  Token on every form          securereg/settings.py
Stolen session              Safe cookies, idle sign-out  accounts/middleware.py
Attackers scanning site     Honeypot (fake admin pages)  monitoring/honeypot.py
Repeated attacks            Detection rules, IP block    monitoring/ids.py
No evidence afterwards      Log of security events       monitoring/audit.py

Every security setting (limits, times, thresholds) is in one file, with
the reason beside it: securereg/settings.py


==========================================================================
5. HOW EACH FEATURE WORKS
==========================================================================

5.1 SIGN-UP
  * Anyone can sign up, but only as a normal user. The form has no role
    field, and extra values such as role=admin are ignored.
  * Usernames: 3-30 letters, numbers, dots, dashes and underscores. This
    stops look-alike names made with foreign characters.
  * The emailed code lasts 10 minutes, works once, and 5 wrong tries cancel
    the sign-up. Only a keyed hash (HMAC) of the code is stored.
  * One email address can start at most 3 sign-ups an hour, so the form
    cannot be used to flood someone's mailbox.
  * The server checks everything again. JavaScript is only there to help.
  * The code also supports single-use invitation links
    (accounts/invites.py), but no page creates them. Public sign-up is the
    normal way in.

5.2 PASSWORDS
  * 12 to 128 characters, and rated Strong or better. (Inside the code this
    is a score of at least 60 out of 100.)
  * The score looks for real weaknesses: common words (also "P@ssw0rd"),
    keyboard runs (qwerty), sequences (abcd), repeats and years.
  * Refused: 10,000 common passwords, anything containing the username or
    email, and the current or last 5 passwords.
  * Expires after 90 days, with a warning 14 days before. Must be 24 hours
    old before it can be changed, so nobody can cycle back to an old one.
  * Forgotten the current password while signed in? A code sent to the
    registered email can be used instead.
  * Optional check against known data leaks (HIBP_CHECK_ENABLED=1). Only
    the first part of a hash is sent, never the password.

5.3 HOW DATA IS STORED
  * Passwords: Argon2id (64 MiB of memory, 3 passes) with a random salt.
  * Pepper: a secret mixed into each password and kept in .env, not in the
    database. A stolen database alone is not enough to crack passwords.
  * Email addresses and two-factor keys: encrypted with Fernet (AES-128).
  * Email search: a keyed hash (a "blind index") finds an address and keeps
    it unique without storing it in readable form.
  * Backup codes and CAPTCHA answers: stored only as hashes.

5.4 SIGN-IN
  * 3 wrong passwords in a row lock the account for 1 minute, then 2, 4 and
    so on, up to 1 hour. The page says how long is left.
  * Unknown usernames get the same messages, the same lock and the same
    response time, so an attacker cannot tell which accounts exist.
  * Two-factor codes follow the RFC 6238 standard. A used code cannot be
    used again. Turning two-factor off needs the password and a code.
  * 8 single-use backup codes cover a lost phone.
  * Sessions end after 15 minutes without activity, or 8 hours at most.

5.5 CAPTCHA AND BOT CHECKS
  * Four types, chosen at random: distorted text, a sum, a photo grid and a
    slider puzzle. The images are made on the server.
  * A wrong answer keeps the same puzzle. A new one comes after 3 wrong
    answers or 2 minutes. A refresh button appears after 2 wrong answers.
  * Puzzles get harder after repeated failures.
  * Also: a hidden field that only bots fill in, and a check that the form
    was not completed in under 3 seconds.
  * Works with a keyboard and screen readers.

5.6 ADMIN PANEL
  * Security monitor: live figures and charts, locked accounts and blocked
    addresses. Click a figure to see the events behind it.
  * Users: search, change role, deactivate, unlock, reset two-factor,
    delete. Admins never see passwords, two-factor keys or backup codes.
  * All events: the full log, with filters.
  * Honeypot: settings and visits.
  * Admin actions are logged too. The last active admin cannot be removed.

5.7 ATTACK DETECTION
  An address is blocked for 30 minutes by default when one of these happens:
    R1  15 failed sign-ins from one address in 10 minutes
    R2  5 different usernames tried from one address
    R4  5 attack patterns (SQL injection, XSS and similar)
    R5  the hidden bot field is filled in
    R6  a login attempt on a fake admin page, or 3 visits to one
  R3 (one account attacked from 5 addresses) raises a critical alert only.
  Events are saved in the database and in logs/security.log. Passwords and
  other secrets are never written to the log.

5.8 BROWSER PROTECTION
  * Strict Content Security Policy: scripts and styles load only from this
    site, and none are written inside the pages.
  * The pages cannot be placed in a frame on another site (clickjacking).
  * Cookies cannot be read by JavaScript (HttpOnly) and are not sent from
    other sites (SameSite=Strict).
  * Error pages do not reveal technical details when DEBUG is off.


==========================================================================
6. PAGES
==========================================================================
FOR EVERYONE
    /accounts/register/          create an account
    /accounts/signup/verify/     enter the emailed code
    /accounts/login/             sign in

FOR SIGNED-IN USERS
    /accounts/dashboard/         My account: details, security, activity
    /accounts/password/change/   change password
    /accounts/2fa/               two-factor and backup codes

FOR ADMINS
    /monitoring/dashboard/       Security monitor
    /monitoring/users/           Users
    /monitoring/events/          All events
    /monitoring/honeypot/        Honeypot
    /secure-admin/               the real Django admin

TRAPS (fake pages)
    /admin/  /wp-login.php  /phpmyadmin/  and others


==========================================================================
7. PROJECT FILES
==========================================================================
securereg/       settings.py (all security settings) and main URLs
accounts/        sign-up, sign-in, passwords, two-factor, roles
captcha/         CAPTCHA images, puzzles and answer checking
monitoring/      admin panel, event log, attack detection, honeypot
templates/       HTML pages
static/          CSS, JavaScript and fonts (all stored locally)
data/            list of 10,000 common passwords (SecLists)
logs/            log files, created when the site runs
manage.py        runs every command
requirements.txt Python packages

The accounts, captcha and monitoring folders each have a tests/ folder.

Good files to read first:
    securereg/settings.py    accounts/models.py    accounts/views.py
    monitoring/ids.py


==========================================================================
8. AUTOMATED TESTS
==========================================================================
    python manage.py test

There are 265 tests. They use a separate temporary database, so your data
is not touched. A good result ends with "OK".

    accounts     175   sign-up, sign-in, lock, passwords, two-factor
    captcha       26   puzzles, wrong answers, expiry, bots
    monitoring    64   admin panel, permissions, detection, honeypot


==========================================================================
9. KNOWN LIMITS, AND USING IT ON A REAL SERVER
==========================================================================
LIMITS
  * Modern AI can solve some CAPTCHAs. That is why the account lock and
    request limits exist as well.
  * On your own computer the site uses HTTP. HTTPS needs a real server.
  * Request limits are kept in memory, so they reset when the site restarts.
  * If .env is lost, existing passwords, emails and two-factor keys cannot
    be recovered, because the secret keys are gone. Keep a safe copy.
  * A few parts of the Django admin look plain because the strict Content
    Security Policy blocks its inline styles.

ON A REAL SERVER
  * Set DEBUG=False and USE_HTTPS=1. This turns on secure cookies, HSTS and
    the redirect to HTTPS. Never use DEMO_MODE.
  * Use a production server such as gunicorn, and run
    python manage.py collectstatic
  * Use Redis for the cache so all server processes share request limits.
  * Keep the secrets in a secrets manager. Never commit .env.


==========================================================================
10. USEFUL COMMANDS AND COMMON PROBLEMS
==========================================================================
"Database settings missing from .env"
    Do step 3 in section 2.

"Your network is blocked for now" while testing
    python manage.py unblock_ip 127.0.0.1

The verification email did not arrive
    Look in the terminal running the website (see section 2).

The two-factor code is refused
    Set the phone's clock to automatic. The codes depend on the time.

The page looks old after an update
    Press Ctrl+F5.

Delete old log events (keeps 180 days and all critical events)
    python manage.py prune_events


==========================================================================
11. SHORT GLOSSARY
==========================================================================
Argon2id    a slow, memory-heavy way to hash passwords, hard to crack
Salt        random data added to each password before hashing
Pepper      a secret added to every password, kept outside the database
Hash        a one-way result that cannot be turned back into the original
HMAC        a hash that also needs a secret key
TOTP / 2FA  a code from a phone app that changes every 30 seconds
CSP         a rule telling the browser which scripts it may run
CSRF        another website making your browser send a request unasked
XSS         an attacker's script running inside a trusted page
IDS         intrusion detection system: rules that spot attacks
Honeypot    a fake page or field that only attackers or bots would use
ORM         Django's safe way to talk to the database without raw SQL
