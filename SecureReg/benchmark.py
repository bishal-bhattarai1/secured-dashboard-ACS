"""
benchmark.py - measurements to justify the security parameters in the report.

    python benchmark.py

1. Password hashing cost: fast hashes vs PBKDF2 vs Argon2id (ours), with the
   implied attacker guess rate and time to exhaust a 10k wordlist.
2. Argon2id parameter tuning: how memory/time cost affect login latency
   (target: roughly 100-500 ms per hash on the server).
3. Password strength estimator: example passwords, scores and crack times.
4. CAPTCHA generation speed.
"""
import hashlib
import os
import statistics
import time

os.environ.setdefault("DJANGO_SETTINGS_MODULE", "securereg.settings")
import django  # noqa: E402

django.setup()

from argon2 import PasswordHasher, Type  # noqa: E402
from django.conf import settings  # noqa: E402
from django.contrib.auth.hashers import make_password  # noqa: E402

from accounts.password_strength import estimate_strength, load_wordlist  # noqa: E402
from captcha import generator  # noqa: E402

PASSWORD = "Tr4vel-Kettle-Orbit-91!"


def timeit(fn, repeat):
    samples = []
    for _ in range(repeat):
        start = time.perf_counter()
        fn()
        samples.append(time.perf_counter() - start)
    return statistics.median(samples)


def human(seconds):
    for unit, size in (("years", 31536000), ("days", 86400), ("hours", 3600), ("min", 60), ("s", 1)):
        if seconds >= size:
            return f"{seconds / size:,.1f} {unit}"
    return f"{seconds * 1000:,.2f} ms"


def table(headers, rows):
    widths = [max(len(str(x)) for x in col) for col in zip(headers, *rows)]
    line = "  ".join(f"{{:<{w}}}" for w in widths)
    print(line.format(*headers))
    print("  ".join("-" * w for w in widths))
    for r in rows:
        print(line.format(*r))
    print()


def bench_hashers():
    print("=" * 78)
    print("1. PASSWORD HASHING COST (single CPU core, median)")
    print("=" * 78)
    cases = [
        ("MD5 (unsalted - INSECURE)", lambda: hashlib.md5(PASSWORD.encode()).hexdigest(), 2000),   # noqa: S324
        ("SHA-256 (unsalted - INSECURE)", lambda: hashlib.sha256(PASSWORD.encode()).hexdigest(), 2000),
        ("PBKDF2-SHA256 (Django default)", lambda: make_password(PASSWORD, hasher="pbkdf2_sha256"), 3),
        ("Argon2id (Django default params)", lambda: make_password(PASSWORD, hasher="argon2"), 5),
        (f"Argon2id + pepper (ours: m={settings.ARGON2_MEMORY_COST // 1024}MiB, "
         f"t={settings.ARGON2_TIME_COST}, p={settings.ARGON2_PARALLELISM})",
         lambda: make_password(PASSWORD), 5),
    ]
    rows = []
    for name, fn, repeat in cases:
        t = timeit(fn, repeat)
        rate = 1 / t
        rows.append((name, f"{t * 1000:,.1f} ms" if t >= 1e-3 else f"{t * 1e6:,.2f} µs", f"{rate:,.0f}/s", human(10000 / rate)))
    table(["Algorithm", "Time/hash", "Guesses/s/core", "Exhaust 10k list"], rows)
    print("A GPU is ~1000x faster than one core on MD5/SHA-256, but gains little on")
    print("Argon2id because every guess needs its own large block of memory.\n")


def bench_argon2_params():
    print("=" * 78)
    print("2. ARGON2ID PARAMETER TUNING (OWASP minimum is m=19 MiB, t=2, p=1)")
    print("=" * 78)
    rows = []
    for m_mib, t, p in [(19, 2, 1), (46, 1, 1), (64, 2, 4), (64, 3, 4), (128, 3, 4)]:
        ph = PasswordHasher(time_cost=t, memory_cost=m_mib * 1024, parallelism=p, type=Type.ID)
        dur = timeit(lambda: ph.hash(PASSWORD), 3)
        marker = "  <- configured" if (m_mib * 1024, t, p) == (
            settings.ARGON2_MEMORY_COST, settings.ARGON2_TIME_COST, settings.ARGON2_PARALLELISM) else ""
        rows.append((f"{m_mib} MiB", t, p, f"{dur * 1000:,.1f} ms{marker}"))
    table(["Memory", "Time cost", "Lanes", "Time per hash"], rows)


def bench_strength():
    print("=" * 78)
    print("3. PASSWORD STRENGTH ESTIMATOR")
    print("=" * 78)
    common = load_wordlist(str(settings.COMMON_PASSWORDS_FILE))
    samples = ["password", "P@ssw0rd", "Password2024!", "qwertyuiop123", "Summer2024!!!!",
               "JohnSmith1990", "correcthorsebattery", "correct horse battery staple",
               "Tr4vel-Kettle-Orbit-91!", "x7#Kq!vR2mP9@wL4"]
    rows = []
    for pwd in samples:
        r = estimate_strength(pwd, common, ["johnsmith"])
        ct = r["crack_times"]
        rows.append((pwd, r["score"], r["label"], r["naive_bits"], ct["online"], ct["offline_slow"], ct["offline_fast"],
                     "accept" if r["score"] >= settings.PASSWORD_MIN_SCORE and len(pwd) >= 12 else "reject"))
    table(["Password", "Score/100", "Label", "Naive bits", "Online (throttled)", "Offline Argon2id",
           "Offline fast hash", "Policy"], rows)
    t = timeit(lambda: estimate_strength("a1!B" * 32, common), 20)
    print(f"Worst-case analysis time (128-char input): {t * 1000:.2f} ms\n")


def bench_captcha():
    print("=" * 78)
    print("4. CAPTCHA GENERATION")
    print("=" * 78)
    rows = []
    for kind in ("text", "math", "grid", "slider"):
        t = timeit(lambda k=kind: generator.generate(k), 20)
        payload = generator.generate(kind)[1]
        size = len(payload["image"]) + len(payload.get("piece") or b"")
        rows.append((kind, f"{t * 1000:.1f} ms", f"{size:,} bytes"))
    table(["Type", "Time", "PNG size"], rows)
    space = len(generator.ALPHABET) ** settings.CAPTCHA_LENGTH
    print(f"Text CAPTCHA answer space: {len(generator.ALPHABET)}^{settings.CAPTCHA_LENGTH} = {space:,} "
          f"(at most 3 guesses per challenge, which expires after 2 minutes)\n")


if __name__ == "__main__":
    bench_hashers()
    bench_argon2_params()
    bench_strength()
    bench_captcha()
