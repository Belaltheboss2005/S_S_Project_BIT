"""Shared test helpers: app factory and a login that completes the second factor."""
import os
import re
import sys
import tempfile

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.join(HERE, "..")
sys.path.insert(0, ROOT)
os.chdir(ROOT)

import db as dbmod  # noqa: E402
from app import create_app  # noqa: E402


class Counter:
    def __init__(self):
        self.ok = 0
        self.fail = 0

    def check(self, name, cond):
        if cond:
            self.ok += 1
            print("PASS", name)
        else:
            self.fail += 1
            print("FAIL", name)

    def finish(self):
        print(f"\n{self.ok} passed, {self.fail} failed")
        sys.exit(1 if self.fail else 0)


def make_app(**overrides):
    path = os.path.join(tempfile.mkdtemp(), "t.db")
    # Never let a developer's real .env leak into a test run: not the secrets (Gmail password,
    # Google keys) and not the deployment profile (HTTPS cookies, passkey origin, production mode,
    # travel action). Every suite starts from the same plain development settings; a test that
    # needs production values passes them explicitly as overrides.
    cfg = {"DATABASE": path, "TESTING": True, "SMTP_HOST": "", "SMTP_USER": "", "SMTP_PASSWORD": "",
           "GOOGLE_CLIENT_ID": "", "GOOGLE_CLIENT_SECRET": "",
           "GOOGLE_REDIRECT_URI": "http://localhost:5000/auth/google/callback",
           "SESSION_COOKIE_SECURE": False, "SESSION_BIND_IP": False,
           "WEBAUTHN_RP_ID": "localhost", "WEBAUTHN_ORIGIN": "http://localhost:5000",
           "APP_ENV": "development", "TRAVEL_ACTION": "alert"}
    cfg.update(overrides)
    app = create_app(cfg)
    with app.app_context():
        dbmod.init_db()
    app.db_path = path
    return app


def last_code(app, to=None):
    """The 6-digit code from the newest verification email (optionally for one recipient)."""
    for msg in reversed(app.extensions.get("outbox", [])):
        if "verification code" in msg["subject"] and (to is None or msg["to"] == to):
            return re.search(r"\b(\d{6})\b", msg["body"]).group(1)
    raise AssertionError("no verification email found")


def full_login(app, email, password, client=None, headers=None, net=None, setup="email"):
    """Password step + second factor via email code. First-time users enrol `setup`='email'."""
    c = client or app.test_client()
    kw = {"headers": headers or {}, "environ_overrides": net or {}}
    r = c.post("/login", data={"email": email, "password": password}, **kw)
    assert r.status_code == 302 and "/mfa" in r.headers["Location"], "password step failed"
    page = c.get("/mfa/", **kw).get_data(as_text=True)
    if "Set up two-step verification" in page:
        c.post("/mfa/setup/start", data={"method": "email"}, **kw)
        r = c.post("/mfa/setup/confirm", data={"code": last_code(app, email)}, **kw)
    else:
        r = c.post("/mfa/verify/email", data={"code": last_code(app, email)}, **kw)
    assert r.status_code == 302, "second factor failed"
    return c
