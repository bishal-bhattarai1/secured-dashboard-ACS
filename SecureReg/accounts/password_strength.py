"""
accounts/password_strength.py - zxcvbn-style, pattern-aware strength estimator.

WHY NOT JUST COUNT CHARACTER TYPES?
"Password2024!" has upper, lower, digit and symbol, and naive entropy rates it
at 85 bits, yet it falls in the first seconds of any cracking run. Attackers
try dictionary words, leetspeak, keyboard walks, sequences, repeats and years
long before brute force. This estimator models those strategies (a simplified
version of Dropbox's zxcvbn):

  1. NAIVE ENTROPY = length x log2(pool). Pool = lower 26 + upper 26 +
     digits 10 + symbols 33 + other Unicode 100, for each class present.
  2. Find every weak PATTERN and give it its REAL entropy - the bits an
     attacker needs to guess it:
        dictionary word  log2(rank in common_passwords.txt) + caps/leet bits
        user's own name  ~1 bit (it is the attacker's first guess)
        keyboard walk    zxcvbn's formula (start key x turns x adjacency)
        sequence         start character x length x direction
        repeat           bits of the repeated block + log2(repeat count)
        year 1950-2039   log2(90)
  3. Choose NON-OVERLAPPING patterns GREEDILY, biggest saving first.
  4. EFFECTIVE bits = pattern bits + log2(pool) for every character not in a
     pattern, + log2(#patterns) for the order they appear in.
  5. CAPS: an exact common password is capped at 5 bits; a common word plus
     decoration ("Password2024!") is capped at 30 bits.
  6. score 0-100 = effective bits; bands Very weak <28, Weak <36, Fair <60,
     Strong <80, Very strong 80+; crack times for three attacker models.

SECURITY: every step is O(n) or O(n^2) with n <= 128 (PASSWORD_MAX_LENGTH)
and no backtracking regex, so the analyser itself cannot be used for DoS.

The browser runs a lighter copy (static/js/strength.js) for instant
feedback, but THIS server-side check is authoritative: anything done in the
browser can be bypassed by an attacker.
"""
import math
import re
from functools import lru_cache
from types import MappingProxyType

# ---------------------------------------------------------------- constants
POOL_LOWER, POOL_UPPER, POOL_DIGIT, POOL_SYMBOL, POOL_UNICODE = 26, 26, 10, 33, 100

# Bands on the 0-100 score (= effective bits).
BANDS = [(28, "Very weak"), (36, "Weak"), (60, "Fair"), (80, "Strong"), (math.inf, "Very strong")]
LABELS = [label for _, label in BANDS]

EXACT_COMMON_CAP_BITS = 5      # the whole password is on the common list
DECORATED_COMMON_CAP_BITS = 30  # common word + digits/symbols, e.g. "Password2024!"
MAX_DECORATION_CHARS = 8

# Attacker models for the crack-time estimate (guesses per second).
ONLINE_RATE_LIMITED_PER_SEC = 100 / 3600   # online, throttled by rate limits/lockout: ~100/hour
OFFLINE_ARGON2_PER_SEC = 1e4                # stolen DB, our Argon2id + pepper, GPU rig
OFFLINE_FAST_HASH_PER_SEC = 1e10            # stolen DB, unsalted MD5/SHA-1, GPU rig

# Two leetspeak maps because "1" and "!" can stand for either "i" or "l".
_LEET = {"@": "a", "4": "a", "8": "b", "(": "c", "3": "e", "6": "g", "9": "g", "0": "o",
         "$": "s", "5": "s", "7": "t", "+": "t", "2": "z", "|": "l"}
LEET_MAPS = (str.maketrans({**_LEET, "1": "i", "!": "i"}), str.maketrans({**_LEET, "1": "l", "!": "l"}))

# US QWERTY layout: (unshifted row, shifted row, horizontal offset of the row).
_KEY_ROWS = [("`1234567890-=", "~!@#$%^&*()_+", 0.0),
             ("qwertyuiop[]\\", "QWERTYUIOP{}|", 0.5),
             ("asdfghjkl;'", 'ASDFGHJKL:"', 0.75),
             ("zxcvbnm,./", "ZXCVBNM<>?", 1.25)]
KEY_POS, SHIFTED = {}, {}
for _row, (_plain, _shift, _offset) in enumerate(_KEY_ROWS):
    for _col, (_p, _s) in enumerate(zip(_plain, _shift)):
        KEY_POS[_p] = (_row, _col + _offset)
        SHIFTED[_s] = _p


def _key_step(a, b):
    """Direction of the a->b keystroke if the keys touch, else None."""
    pa, pb = KEY_POS.get(SHIFTED.get(a, a)), KEY_POS.get(SHIFTED.get(b, b))
    if not pa or not pb or pa == pb:
        return None
    dy, dx = pb[0] - pa[0], pb[1] - pa[1]
    if (dy == 0 and abs(dx) == 1) or (abs(dy) == 1 and abs(dx) <= 0.75):
        return dy, round(dx * 4)
    return None


KEYBOARD_KEYS = len(KEY_POS)
KEYBOARD_AVG_DEGREE = sum(1 for a in KEY_POS for b in KEY_POS if _key_step(a, b)) / KEYBOARD_KEYS


# ---------------------------------------------------------------- helpers
@lru_cache(maxsize=4)
def load_wordlist(path):
    """
    Load the common-password list once. Returns a read-only {word: rank}
    mapping (rank 1 = most common), so lookups are O(1) and the rank gives
    the word's real guess cost. Missing file -> empty mapping (fail safe:
    the other checks still run).
    """
    ranks = {}
    try:
        with open(path, "r", encoding="utf-8", errors="ignore") as fh:
            for line in fh:
                word = line.strip().lower()
                if word and word not in ranks:
                    ranks[word] = len(ranks) + 1
    except OSError:
        pass
    return MappingProxyType(ranks)


def _char_class(ch):
    if "a" <= ch <= "z":
        return "lower"
    if "A" <= ch <= "Z":
        return "upper"
    if "0" <= ch <= "9":
        return "digit"
    return "symbol" if ord(ch) < 128 else "unicode"


_CLASS_POOL = {"lower": POOL_LOWER, "upper": POOL_UPPER, "digit": POOL_DIGIT,
               "symbol": POOL_SYMBOL, "unicode": POOL_UNICODE}


def charset_size(text):
    """Pool size: the sum of the classes present (lower/upper/digit/symbol/unicode)."""
    return max(sum(_CLASS_POOL[c] for c in {_char_class(ch) for ch in text}), 1)


def naive_bits(text):
    return len(text) * math.log2(charset_size(text)) if text else 0.0


def _log2_combinations(n, k_max):
    """log2(sum of C(n, k) for k = 1..k_max) - ways to place k_max changes in n chars."""
    total = sum(math.comb(n, k) for k in range(1, min(k_max, n) + 1))
    return math.log2(total) if total > 1 else (1.0 if total == 1 else 0.0)


def _caps_bits(token):
    """Capitalisation: "password" 0, "Password"/"PASSWORD"/"passworD" 1 bit, mixed more."""
    upper = sum(ch.isupper() for ch in token)
    lower = sum(ch.islower() for ch in token)
    if upper == 0:
        return 0.0
    if lower == 0 or (upper == 1 and (token[0].isupper() or token[-1].isupper())):
        return 1.0
    return _log2_combinations(upper + lower, min(upper, lower))


def _runs(s, related, min_len):
    """Yield (start, end) spans where every adjacent pair satisfies `related`. Linear time."""
    i, n = 0, len(s)
    while i < n:
        j = i + 1
        while j < n and related(s[j - 1], s[j]):
            j += 1
        if j - i >= min_len:
            yield i, j
            i = j
        else:
            i += 1


def format_duration(seconds):
    if seconds < 1:
        return "less than a second"
    for name, size in (("century", 3153600000), ("year", 31536000), ("month", 2592000), ("day", 86400),
                       ("hour", 3600), ("minute", 60), ("second", 1)):
        if seconds >= size:
            if name == "century":
                return "centuries"
            v = int(seconds // size)
            return f"{v} {name}{'' if v == 1 else 's'}"
    return "less than a second"


def _user_words(user_inputs):
    """Username/email and their parts: "alice.smith@uni.ac.uk" also yields "alice" and "smith"."""
    words = set()
    for item in user_inputs:
        if item:
            item = str(item).lower()
            words.add(item)
            words.update(re.split(r"[@._+\-\s]", item))
    return frozenset(w for w in words if len(w) >= 3)


# ---------------------------------------------------------------- pattern matchers
# Each returns candidates (start, end, bits, kind). Overlaps are resolved later.

def _match_dictionary(password, common, user_words):
    n, lower = len(password), password.lower()
    unleets = [lower.translate(m) for m in LEET_MAPS]
    user_lengths = {len(w) for w in user_words}
    max_len = max(32, max(user_lengths, default=0))   # the common list's longest entry is ~18
    out = []
    for i in range(n):
        for j in range(i + 3, min(n, i + max_len) + 1):
            raw, token = lower[i:j], password[i:j]
            variants = dict.fromkeys([raw] + [u[i:j] for u in unleets])   # de-duplicated, ordered

            def subs(v):   # leetspeak: ~1 bit per substituted character
                return sum(a != b for a, b in zip(raw, v))

            if j - i in user_lengths:
                hit = next((v for v in variants if v in user_words), None)
                if hit is not None:
                    out.append((i, j, 1.0 + _caps_bits(token) + subs(hit), "user_input"))
                    continue
            if j - i >= 4:
                hits = [(common[v], subs(v)) for v in variants if v in common]
                if hits:
                    rank, leet = min(hits)
                    out.append((i, j, math.log2(rank + 1) + _caps_bits(token) + leet, "dictionary"))
    return out


def _match_keyboard(password):
    out = []
    n, i = len(password), 0
    while i < n - 1:
        j, turns, last_dir = i + 1, 0, None
        while j < n:
            step = _key_step(password[j - 1], password[j])
            if step is None:
                break
            if step != last_dir:
                turns, last_dir = turns + 1, step
            j += 1
        length = j - i
        if length >= 4:
            # zxcvbn spatial formula: sum over lengths L and turns t of
            # C(L-1, t-1) * keys * degree^t.
            guesses = sum(math.comb(L - 1, t - 1) * KEYBOARD_KEYS * KEYBOARD_AVG_DEGREE ** t
                          for L in range(2, length + 1) for t in range(1, min(turns, L - 1) + 1))
            token = password[i:j]
            shifted = sum(ch in SHIFTED for ch in token)
            bits = math.log2(guesses) + (0 if shifted == 0 else 1.0 if shifted == length
                                         else _log2_combinations(length, min(shifted, length - shifted)))
            out.append((i, j, bits, "keyboard"))
            i = j
        else:
            i += 1
    return out


def _match_sequences(password):
    out = []
    for step in (1, -1):
        def related(a, b, s=step):
            return _char_class(a) == _char_class(b) in ("lower", "upper", "digit") and ord(b) - ord(a) == s
        for i, j in _runs(password, related, 3):
            first = password[i]
            if first in "aAzZ019":
                base = 4                 # the obvious starting points
            elif first.isdigit():
                base = 10
            else:
                base = 26
            out.append((i, j, math.log2(base * (j - i) * (1 if step == 1 else 2)), "sequence"))
    return out


def _match_repeats(password, common):
    """Repeated characters ("aaaa", >=3) and repeated blocks ("abcabc", >=2)."""
    out, n = [], len(password)
    i = 0
    while i < n:
        best = None
        for b in range(1, (n - i) // 2 + 1):
            block, k = password[i:i + b], 1
            while password[i + k * b:i + (k + 1) * b] == block:
                k += 1
            if k >= (3 if b == 1 else 2) and (best is None or k * b > best[1] * best[0]):
                best = (b, k)
        if best:
            b, k = best
            block = password[i:i + b].lower()
            block_bits = math.log2(common[block] + 1) if block in common else naive_bits(password[i:i + b])
            out.append((i, i + b * k, block_bits + math.log2(k), "repeat"))
            i += b * k
        else:
            i += 1
    return out


_YEAR_RE = re.compile(r"19[5-9]\d|20[0-3]\d")


def _match_years(password):
    return [(m.start(), m.end(), math.log2(90), "year") for m in _YEAR_RE.finditer(password)]


# ---------------------------------------------------------------- main entry point
def _band(score):
    return next(level for level, (limit, _) in enumerate(BANDS) if score < limit)


def estimate_strength(password, common=MappingProxyType({}), user_inputs=(), min_length=12, min_score=60):
    """
    Analyse `password`. `common` is load_wordlist(...); `user_inputs` are the
    username/email. Returns a JSON-safe dict:
        score (0-100), level (0-4), label, entropy_bits, naive_bits,
        crack_times {online, offline_slow, offline_fast}, warnings,
        suggestions, checklist {...: bool}, patterns [{kind, start, end, bits}],
        min_score, min_length
    The password itself is never included in the result.
    """
    if not isinstance(common, (dict, MappingProxyType)):
        common = {w: r for r, w in enumerate(common, 1)}   # tolerate a plain set/list
    password = password or ""
    n = len(password)
    lowered = password.lower()
    user_words = _user_words(user_inputs)
    pool = charset_size(password)
    per_char = math.log2(pool) if password else 0.0
    naive = n * per_char

    # 1-2. Every candidate pattern with its real cost.
    candidates = []
    if password:
        candidates += _match_dictionary(password, common, user_words)
        candidates += _match_keyboard(password)
        candidates += _match_sequences(password)
        candidates += _match_repeats(password, common)
        candidates += _match_years(password)

    # 3. Greedy, non-overlapping: the pattern that saves the most bits wins.
    candidates.sort(key=lambda c: ((c[1] - c[0]) * per_char - c[2], c[1] - c[0]), reverse=True)
    covered = [False] * n
    chosen = []
    for i, j, bits, kind in candidates:
        if (j - i) * per_char - bits > 0 and not any(covered[i:j]):
            covered[i:j] = [True] * (j - i)
            chosen.append((i, j, bits, kind))
    chosen.sort()

    # 4. Effective entropy.
    bits = sum(c[2] for c in chosen) + covered.count(False) * per_char
    if len(chosen) > 1:
        bits += math.log2(len(chosen))   # the attacker must also guess the order of the parts
    bits = min(bits, naive)              # patterns can only ever make a password weaker

    # 5. Caps for the two classic human choices.
    exact_common = bool(password) and any(
        v in common for v in [lowered] + [lowered.translate(m) for m in LEET_MAPS])
    dict_parts = [c for c in chosen if c[3] == "dictionary"]
    decoration = "".join(ch for k, ch in enumerate(password)
                         if not any(i <= k < j for i, j, _, _ in dict_parts))
    decorated_common = (not exact_common and len(dict_parts) == 1
                        and 0 < len(decoration) <= MAX_DECORATION_CHARS
                        and not any(ch.isalpha() for ch in decoration))
    if exact_common:
        bits = min(bits, EXACT_COMMON_CAP_BITS)
    elif decorated_common:
        bits = min(bits, DECORATED_COMMON_CAP_BITS)

    score = max(0, min(100, int(round(bits))))
    level = _band(score)

    # 6. Crack times: on average the attacker succeeds half-way through the
    #    search space. Capped so a 128-character password cannot overflow.
    guesses = 2.0 ** min(bits, 512) / 2
    crack_times = {
        "online": format_duration(guesses / ONLINE_RATE_LIMITED_PER_SEC),
        "offline_slow": format_duration(guesses / OFFLINE_ARGON2_PER_SEC),
        "offline_fast": format_duration(guesses / OFFLINE_FAST_HASH_PER_SEC),
    }

    kinds = {c[3] for c in chosen}
    has_user_input = any(w in lowered or any(w in lowered.translate(m) for m in LEET_MAPS) for w in user_words)
    classes = {_char_class(ch) for ch in password}
    checklist = {
        "length": n >= min_length,
        "lower": "lower" in classes,
        "upper": "upper" in classes,
        "digit": "digit" in classes,
        "symbol": bool(classes & {"symbol", "unicode"}),
        "not_common": bool(password) and not exact_common and not decorated_common,
        "no_username": bool(password) and not has_user_input,
        "strong_enough": score >= min_score,
    }

    # Warnings say what is wrong; suggestions say what to do about it.
    warnings, suggestions = [], []
    if not password:
        suggestions.append("Enter a password.")
    else:
        if exact_common:
            warnings.append("This is one of the most common passwords - attackers try it first.")
        elif decorated_common:
            warnings.append("A common word with numbers or symbols added is still easy to guess.")
        elif "dictionary" in kinds:
            warnings.append("Contains a common password or word.")
        if has_user_input:
            warnings.append("Contains your username or email address.")
        if "keyboard" in kinds:
            warnings.append("Keyboard patterns like 'qwerty' or '1qaz' are easy to guess.")
        if "sequence" in kinds:
            warnings.append("Sequences like 'abcd' or '9876' are easy to guess.")
        if "repeat" in kinds:
            warnings.append("Repeats like 'aaaa' or 'abcabc' are easy to guess.")
        if "year" in kinds:
            warnings.append("Years are easy to guess.")

        if n < min_length:
            suggestions.append(f"Use at least {min_length} characters - length matters most.")
        if has_user_input:
            suggestions.append("Do not include your username or email.")
        if any(c[3] == "dictionary" and password[c[0]:c[1]] != password[c[0]:c[1]].lower() for c in dict_parts):
            suggestions.append("Capitalising a word adds very little.")
        if any(lowered[c[0]:c[1]] not in common for c in dict_parts):
            suggestions.append("Swaps like '@' for 'a' or '0' for 'o' do not fool attackers.")
        if "year" in kinds:
            suggestions.append("Avoid years and dates linked to you.")
        if score < min_score:
            suggestions.append("Add a few more uncommon words or random characters - "
                               "a passphrase of 4-5 random words works well.")

    return {
        "score": score,
        "level": level,
        "label": LABELS[level],
        "entropy_bits": round(bits, 1),
        "naive_bits": round(naive, 1),
        "crack_times": crack_times,
        "warnings": warnings,
        "suggestions": suggestions,
        "checklist": checklist,
        "patterns": [{"kind": k, "start": i, "end": j, "bits": round(b, 1)} for i, j, b, k in chosen],
        "min_score": min_score,
        "min_length": min_length,
    }
