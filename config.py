"""Application configuration. Secrets come from the environment, never from source."""
import os
import secrets

BASE_DIR = os.path.dirname(os.path.abspath(__file__))


def load_env_file(path=None):
    """Load KEY=VALUE lines from a .env file into os.environ (real environment variables win).

    This keeps secrets such as the Gmail App Password out of the source code and out of Git:
    `.env` is listed in .gitignore. Tiny on purpose (no extra dependency).
    """
    path = path or os.path.join(BASE_DIR, ".env")
    if not os.path.isfile(path):
        return
    with open(path, encoding="utf-8") as f:
        for line in f:
            line = line.strip()
            if not line or line.startswith("#") or "=" not in line:
                continue
            key, _, value = line.partition("=")
            key, value = key.strip(), value.strip()
            if len(value) >= 2 and value[0] == value[-1] and value[0] in "\"'":
                value = value[1:-1]
            os.environ.setdefault(key, value)


load_env_file()


class Config:
    # In production set SECRET_KEY in the environment. In dev we generate a random
    # one per process (sessions reset on restart, which is fine for development).
    SECRET_KEY = os.environ.get("SECRET_KEY") or secrets.token_hex(32)
    DATABASE = os.environ.get("DATABASE", os.path.join("instance", "secureshop.db"))

    SESSION_COOKIE_HTTPONLY = True
    SESSION_COOKIE_SAMESITE = "Lax"
    SESSION_COOKIE_SECURE = os.environ.get("SESSION_COOKIE_SECURE", "0") == "1"
    PERMANENT_SESSION_LIFETIME = 60 * 60 * 2  # 2 hours

    # --- Login sessions (see sessions.py) ---
    AUTH_IDLE_TIMEOUT = 30 * 60          # log out after 30 min of inactivity
    AUTH_ABSOLUTE_TIMEOUT = 8 * 60 * 60  # and never later than 8 h after login
    AUTH_ROTATE_AFTER = 15 * 60          # issue a fresh token every 15 min
    AUTH_ROTATE_GRACE = 30               # old token still accepted for 30 s after rotation
    # Network binding (/24 for IPv4, /64 for IPv6) is OFF by default because users roam between
    # Wi-Fi and mobile data. The User-Agent binding is always on. Set SESSION_BIND_IP=1 to enable.
    SESSION_BIND_IP = os.environ.get("SESSION_BIND_IP", "0") == "1"

    # --- Multi-factor authentication ---
    MFA_PENDING_TTL = 10 * 60            # time allowed between password step and second factor
    EMAIL_CODE_TTL = 10 * 60             # emailed one-time code lifetime
    EMAIL_CODE_MAX_ATTEMPTS = 5          # wrong guesses before the code is burned
    EMAIL_CODE_RESEND_SECONDS = 30       # minimum gap between codes
    MFA_MAX_FAILS = 10                   # failed second-factor attempts per account ...
    MFA_FAIL_WINDOW = 15 * 60            # ... within this many seconds locks the MFA step

    # WebAuthn / passkeys. The RP ID must be a domain name, NOT an IP: browse to
    # http://localhost:5000, not http://127.0.0.1:5000. In production set both to your real domain.
    WEBAUTHN_RP_ID = os.environ.get("WEBAUTHN_RP_ID", "localhost")
    WEBAUTHN_RP_NAME = "SecureShop"
    WEBAUTHN_ORIGIN = os.environ.get("WEBAUTHN_ORIGIN", "http://localhost:5000")

    # --- Login with Google (hidden unless both are set) ---
    GOOGLE_CLIENT_ID = os.environ.get("GOOGLE_CLIENT_ID", "")
    GOOGLE_CLIENT_SECRET = os.environ.get("GOOGLE_CLIENT_SECRET", "")
    GOOGLE_REDIRECT_URI = os.environ.get("GOOGLE_REDIRECT_URI",
                                         "http://localhost:5000/auth/google/callback")

    # --- Outgoing mail (Gmail SMTP with an App Password; see README "Email setup") ---
    # Without SMTP_HOST, emails are printed to the server console instead (development only).
    SMTP_HOST = os.environ.get("SMTP_HOST", "")                      # smtp.gmail.com
    SMTP_PORT = int(os.environ.get("SMTP_PORT", "587"))              # 587 = STARTTLS, 465 = SSL
    SMTP_SECURITY = os.environ.get("SMTP_SECURITY", "starttls")      # starttls | ssl | none (local test servers only)
    SMTP_USER = os.environ.get("SMTP_USER", "")                      # the full Gmail address
    SMTP_PASSWORD = os.environ.get("SMTP_PASSWORD", "")              # the 16-character App Password
    MAIL_FROM_NAME = os.environ.get("MAIL_FROM_NAME", "SecureShop")  # Gmail always sends from SMTP_USER

    MAX_CONTENT_LENGTH = 1 * 1024 * 1024  # 1 MB request cap
    STARTING_CREDIT_CENTS = 10000  # new accounts get $100.00 store credit
