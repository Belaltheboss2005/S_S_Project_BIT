"""Password policy. Owner: Member 1.

Follows NIST SP 800-63B section 5.1.1.2 and OWASP ASVS 4.0 section 2.1, which both say: require
LENGTH, allow every character (spaces, unicode, password-manager output), do NOT force
"one upper, one digit, one symbol" composition rules (they make passwords predictable, e.g.
"Password1!"), and DO reject passwords that are known to be common or breached.

Checks, in order:
  1. length between PASSWORD_MIN_LENGTH (12) and PASSWORD_MAX_LENGTH (128);
  2. not made of one repeated character or a straight keyboard/number run;
  3. does not contain the user's email name or username, or the site name;
  4. not in the built-in list of the most common passwords;
  5. not in the Have I Been Pwned breach corpus (k-anonymity range API: only the first five
     hex characters of the SHA-1 hash are sent; the password and its full hash never leave the
     server). If the service is unreachable the check is skipped and logged, rather than blocking
     sign-ups: availability over a check that the other four rules already partly cover.
"""
import hashlib

from flask import current_app

# A compact list of the most common passwords from public breach statistics (SecLists
# "10-million-password-list-top" and the annual NordPass/SplashData lists) that are long enough
# to pass the length rule, plus their obvious variants. The HIBP check covers everything else.
COMMON = {
    "123456789012", "1234567890123", "12345678901234", "123456123456", "111111111111",
    "000000000000", "123123123123", "121212121212", "qwertyuiopas", "qwertyuiop12",
    "qwertyuiop123", "1q2w3e4r5t6y", "1qaz2wsx3edc", "zaq12wsxcde3", "asdfghjkl123",
    "password1234", "password12345", "password123!", "passwordpassword", "password1234!",
    "p@ssw0rd1234", "p@ssword1234", "passw0rd1234", "iloveyou1234", "iloveyouiloveyou",
    "welcome12345", "welcome123456", "welcome2024!", "welcome2025!", "welcome2026!",
    "letmein12345", "letmeinletmein", "administrator", "administrator1", "admin1234567",
    "adminadmin123", "changeme1234", "changemenow!", "trustno1trustno1", "football1234",
    "baseball1234", "superman1234", "batman123456", "princess1234", "sunshine1234",
    "starwars1234", "dragon123456", "monkey123456", "master123456", "shadow123456",
    "michael12345", "jennifer1234", "computer1234", "internet1234", "whatever1234",
    "qwerty123456", "qwerty1234567", "abc123456789", "abcdefghijkl", "abcd12345678",
    "aaaaaaaaaaaa", "secret123456", "summer2024!!", "winter2024!!", "spring2025!!",
    "autumn2025!!", "december2025", "january2026!", "correcthorsebatterystaple",
    "mypassword123", "mypassword1234", "thisismypassword", "default12345", "test12345678",
    "testtesttest", "guest1234567", "login1234567", "access123456", "hello1234567",
    "helloworld123", "freedom12345", "ninja1234567", "mustang12345", "pokemon12345",
    "liverpool123", "chelsea12345", "arsenal12345", "barcelona123", "realmadrid123",
    "egypt1234567", "cairo1234567", "ahmed1234567", "mohamed12345", "mohamed123456",
}

RUNS = ("0123456789","abcdefghijklmnopqrstuvwxyz", "qwertyuiopasdfghjklzxcvbnm")


def _is_run(pw):
    p = pw.lower()
    if len(set(p)) <= 2:
        return True  # "aaaaaaaaaaaa", "abababababab"
    for run in RUNS:
        for seq in (run, run[::-1]):
            if p in seq * 3:
                return True
    return False


def breached_count(password):
    """How many times HIBP has seen this password, 0 if never, None if the check could not run."""
    import requests  # local import keeps tests without network fast
    digest = hashlib.sha1(password.encode("utf-8")).hexdigest().upper()  # nosec: protocol-defined, not storage
    prefix, suffix = digest[:5], digest[5:]
    try:
        resp = requests.get(f"https://api.pwnedpasswords.com/range/{prefix}",
                            headers={"Add-Padding": "true", "User-Agent": "SecureShop-password-check"},
                            timeout=3)
        resp.raise_for_status()
    except requests.RequestException as exc:
        current_app.logger.warning("breached-password check unavailable: %s", type(exc).__name__)
        return None
    for line in resp.text.splitlines():
        hash_suffix, _, count = line.partition(":")
        if hash_suffix.strip() == suffix:
            return int(count.strip() or 0)
    return 0


def problem(password, email="", username=""):
    """Return a user-facing reason the password is not acceptable, or None if it is fine."""
    cfg = current_app.config
    lo, hi = cfg["PASSWORD_MIN_LENGTH"], cfg["PASSWORD_MAX_LENGTH"]
    if len(password) < lo:
        return f"Password must be at least {lo} characters. A short phrase of several words works well."
    if len(password) > hi:
        return f"Password must be at most {hi} characters."
    p = password.lower()
    if _is_run(password):
        return "Password is too predictable (repeated characters or a keyboard/number run)."
    personal = [email.partition("@")[0].lower(), username.lower(), "secureshop"]
    if any(len(part) >= 3 and part in p for part in personal):
        return "Password must not contain your email name, your username or the site name."
    if p in COMMON:
        return "That password is one of the most commonly used passwords. Please choose another."
    if cfg["PASSWORD_BREACH_CHECK"]:
        seen = breached_count(password)
        if seen:
            return (f"That password has appeared in {seen:,} known data breaches, so attackers try it "
                    "first. Please choose a different one.")
    return None
