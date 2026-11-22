"""Login with Google: flow protections and account linking. Network calls to Google are stubbed.
Run: python tests/test_google.py"""
import io
import logging
import sqlite3
from unittest.mock import patch
from urllib.parse import parse_qs, urlparse

import helpers
import requests
from google.auth import exceptions as google_exceptions
from identity import google_login
from helpers import Counter, full_login, last_code, make_app

t = Counter()
check = t.check
CFG = {
    "GOOGLE_CLIENT_ID": "test-client-id.apps.googleusercontent.com",
    "GOOGLE_CLIENT_SECRET": "s3cret",
    "GOOGLE_REDIRECT_URI": "http://localhost:5000/auth/google/callback",
}


def row(app, sql, args=()):
    con = sqlite3.connect(app.db_path)
    con.row_factory = sqlite3.Row
    out = con.execute(sql, args).fetchall()
    con.commit()
    con.close()
    return out


def start(c):
    r = c.get("/auth/google/start")
    return r, {k: v[0] for k, v in parse_qs(urlparse(r.headers["Location"]).query).items()}


def fake_google(claims=None, raise_on_exchange=False):
    """Replace the two functions that talk to Google. Returns a function that sets claims."""
    state = {"claims": claims}

    def exchange(code, verifier):
        if raise_on_exchange:
            raise RuntimeError("token endpoint error")
        state["verifier"] = verifier
        return "fake-id-token"

    def verify(raw):
        return dict(state["claims"])

    google_login.exchange_code = exchange
    google_login.verify_id_token = verify
    return state


fake_state = {}


def sign_in(app, sub="g-111", email="newbuyer@gmail.com", verified=True, nonce_override=None, extra=None, client=None):
    c = client or app.test_client()
    _, q = start(c)
    claims = {"sub": sub, "email": email, "email_verified": verified, "nonce": nonce_override or q["nonce"]}
    claims.update(extra or {})
    global fake_state
    fake_state = fake_google(claims)
    r = c.get(f"/auth/google/callback?code=abc&state={q['state']}")
    return c, r, q


def complete_google_mfa(app, client, email):
    gate = client.get("/mfa/").get_data(as_text=True)
    if "Set up two-step verification" in gate:
        client.post("/mfa/setup/start", data={"method": "email"})
        return client.post("/mfa/setup/confirm", data={"code": last_code(app, email)})
    return client.post("/mfa/verify/email", data={"code": last_code(app, email)})


app = make_app(**CFG)
with app.app_context():
    with patch("google.oauth2.id_token.verify_oauth2_token", return_value={"sub": "g-1"}) as verify:
        google_login.verify_id_token("fake-id-token")
check("Google ID token verification tolerates small clock skew",
      verify.call_args.kwargs["clock_skew_in_seconds"] == 60)

# 1. not configured: button is still visible and explains itself --------------------------------------------------
app = make_app()
check("login page ALWAYS shows the Google button", b"Continue with Google" in app.test_client().get("/login").data)
check("register page shows the Google button too", b"Sign up with Google" in app.test_client().get("/register").data)
c = app.test_client()
r = c.get("/auth/google/start", follow_redirects=True)
check("unconfigured: clicking explains Google login is not set up (no crash, no 404)",
      r.status_code == 200 and b"not set up on this server yet" in r.data)
r = c.get("/auth/google/callback?code=x&state=y", follow_redirects=True)
check("unconfigured: callback is also handled gracefully and logs nobody in",
      b"not set up on this server yet" in r.data and c.get_cookie("sid") is None)

# 2. the redirect to Google -------------------------------------------------------------------------------------
app = make_app(**CFG)
c = app.test_client()
r, q = start(c)
check("redirects to accounts.google.com", r.headers["Location"].startswith("https://accounts.google.com/"))
check("authorization-code flow with openid scope", q["response_type"] == "code" and "openid" in q["scope"])
check("redirect_uri comes from config (not the Host header)", q["redirect_uri"] == "http://localhost:5000/auth/google/callback")
check("PKCE S256 challenge present", q["code_challenge_method"] == "S256" and len(q["code_challenge"]) >= 43)
check("state and nonce are long random values", len(q["state"]) >= 40 and len(q["nonce"]) >= 40 and q["state"] != q["nonce"])
r2, q2 = start(app.test_client())
check("state differs on every attempt", q2["state"] != q["state"])

# 3. callback protections ----------------------------------------------------------------------------------------
c, r, q = sign_in(app)
check("valid Google identity is pending the required local factor",
      r.status_code == 302 and "/mfa" in r.headers["Location"] and c.get("/orders").status_code == 302)
complete_google_mfa(app, c, "newbuyer@gmail.com")
check("local factor completes the Google sign-in", c.get("/orders").status_code == 200)
import base64, hashlib
sent_verifier = fake_state["verifier"]
expected_challenge = base64.urlsafe_b64encode(hashlib.sha256(sent_verifier.encode()).digest()).rstrip(b"=").decode()
check("PKCE: verifier sent to Google matches the challenge sent earlier", expected_challenge == q["code_challenge"])

c = app.test_client()
fake_google({"sub": "x", "email": "a@b.co", "email_verified": True, "nonce": "n"})
r = c.get("/auth/google/callback?code=abc&state=forged", follow_redirects=True)
check("callback without a prior start (forged state) is rejected",
      c.get_cookie("sid") is None and b"could not be verified" in r.data)

c = app.test_client()
_, q = start(c)
fake_google({"sub": "g-2", "email": "z@gmail.com", "email_verified": True, "nonce": q["nonce"]})
c.get("/auth/google/callback?code=abc&state=WRONG-STATE")
check("wrong state is rejected", c.get_cookie("sid") is None)
c.get(f"/auth/google/callback?code=abc&state={q['state']}")
check("...and the state was burned, so even the right one now fails", c.get_cookie("sid") is None)

c, r, q = sign_in(app, nonce_override="not-the-nonce", sub="g-3", email="n@gmail.com")
check("nonce mismatch (replayed ID token) is rejected", c.get_cookie("sid") is None)
c, r, q = sign_in(app, verified=False, sub="g-4", email="uv@gmail.com")
check("unverified Google email is rejected", c.get_cookie("sid") is None and not row(app, "SELECT 1 FROM users WHERE email='uv@gmail.com'"))
c = app.test_client()
_, q = start(c)
fake_google({"sub": "g-5", "email": "ev@gmail.com", "email_verified": "true", "nonce": q["nonce"]})
c.get(f"/auth/google/callback?code=abc&state={q['state']}")
check("email_verified must be boolean true, not a truthy string", c.get_cookie("sid") is None)
c = app.test_client()
_, q = start(c)
fake_google(raise_on_exchange=True, claims={})
c.get(f"/auth/google/callback?code=abc&state={q['state']}")
check("failed token exchange is rejected", c.get_cookie("sid") is None)

c = app.test_client()
_, q = start(c)
response = requests.Response()
response.status_code = 400
response._content = b'{"error":"invalid_grant","error_description":"private response detail"}'
failure = requests.HTTPError("private exception detail", response=response)

def fail_exchange(_code, _verifier):
    raise failure

google_login.exchange_code = fail_exchange
log_capture = io.StringIO()
handler = logging.StreamHandler(log_capture)
app.logger.addHandler(handler)
try:
    c.get(f"/auth/google/callback?code=private-auth-code&state={q['state']}")
finally:
    app.logger.removeHandler(handler)
logged = log_capture.getvalue()
check("token exchange failure logs Google error category and status",
      "code exchange failed" in logged and "http_status=400" in logged
      and "provider_error=invalid_grant" in logged)
check("OAuth diagnostic log omits codes and response details",
      "private-auth-code" not in logged and "private response detail" not in logged
      and "private exception detail" not in logged)
event_detail = row(app, "SELECT detail FROM security_events WHERE event='oauth_token_invalid' ORDER BY id DESC LIMIT 1")[0]["detail"]
check("OAuth diagnostic is available in the security audit log",
      "stage=code_exchange" in event_detail and "provider_error=invalid_grant" in event_detail
      and "private-auth-code" not in event_detail and "private response detail" not in event_detail)

c = app.test_client()
_, q = start(c)
google_login.exchange_code = lambda _code, _verifier: "private-id-token"

def fail_verification(_raw_token):
    raise google_exceptions.InvalidValue("Token has wrong audience private-client-id")

google_login.verify_id_token = fail_verification
log_capture = io.StringIO()
handler = logging.StreamHandler(log_capture)
app.logger.addHandler(handler)
try:
    c.get(f"/auth/google/callback?code=private-auth-code&state={q['state']}")
finally:
    app.logger.removeHandler(handler)
logged = log_capture.getvalue()
check("ID token verification failure is logged as a separate stage",
      "ID token verification failed" in logged and "exception=InvalidValue" in logged
      and "verification_error=wrong_audience" in logged)
check("ID token diagnostic omits token contents",
      "private-id-token" not in logged and "private-client-id" not in logged)
event_detail = row(app, "SELECT detail FROM security_events WHERE event='oauth_token_invalid' ORDER BY id DESC LIMIT 1")[0]["detail"]
check("ID token verification stage is available in the security audit log",
      "stage=id_token_verification" in event_detail
      and "verification_error=wrong_audience" in event_detail
      and "private-id-token" not in event_detail and "private-client-id" not in event_detail)

c = app.test_client()
r = c.get("/auth/google/callback?error=access_denied")
check("user cancelling at Google is handled", r.status_code == 302 and c.get_cookie("sid") is None)
c = app.test_client()
_, q = start(c)
with c.session_transaction() as s:
    s["google_oauth"]["ts"] -= 3600
c.get(f"/auth/google/callback?code=abc&state={q['state']}")
check("stale state (older than 10 min) is rejected", c.get_cookie("sid") is None)

# 4. new account created from Google -------------------------------------------------------------------------------
app = make_app(**CFG)
c, r, q = sign_in(app, sub="g-new", email="Fresh.User@Gmail.com")
u = row(app, "SELECT * FROM users WHERE google_sub='g-new'")[0]
check("account created, email lower-cased, provider=google", u["email"] == "fresh.user@gmail.com" and u["auth_provider"] == "google")
check("starting credit applied and account confirmed", u["credit_cents"] == 10000 and u["confirmed"] == 1)
check("new Google account remains pending until local MFA setup", c.get("/orders").status_code == 302 and c.get_cookie("sid") is None)
complete_google_mfa(app, c, "fresh.user@gmail.com")
check("new Google account completes local email MFA", c.get("/orders").status_code == 200)
check("login audit records Google plus the local factor",
      bool(row(app, "SELECT 1 FROM security_events WHERE event='login_success' AND detail='google+email (setup)'")))
c.post("/logout")
c2, r, _ = sign_in(app, sub="g-new", email="Fresh.User@Gmail.com")
complete_google_mfa(app, c2, "fresh.user@gmail.com")
check("second sign-in finds the same account and requires local MFA",
      len(row(app, "SELECT 1 FROM users WHERE google_sub='g-new'")) == 1 and c2.get("/orders").status_code == 200)
c3, r, _ = sign_in(app, sub="g-new", email="changed.at.google@gmail.com")
complete_google_mfa(app, c3, "fresh.user@gmail.com")
check("matching uses the stable sub, not the email", len(row(app, "SELECT 1 FROM users")) == 3 and c3.get("/orders").status_code == 200)
check("Google-only accounts hide password and MFA settings", b"managed by your Google account" in c3.get("/account/").data)
pw = app.test_client().post("/login", data={"email": "fresh.user@gmail.com", "password": "anything-at-all"})
check("password login is impossible for Google-created accounts", pw.status_code == 200 and b"Incorrect" in pw.data)

# 5. linking to existing local accounts ------------------------------------------------------------------------------
app = make_app(**CFG)
c, r, _ = sign_in(app, sub="g-link", email="user@secureshop.local")
check("verified Google email links to the confirmed local account", row(app, "SELECT google_sub FROM users WHERE email='user@secureshop.local'")[0]["google_sub"] == "g-link")
complete_google_mfa(app, c, "user@secureshop.local")
check("...and logs in only after its local factor", c.get("/orders").status_code == 200)
pwc = app.test_client()
pwc.post("/login", data={"email": "user@secureshop.local", "password": "User#12345"})
check("linked account still requires MFA for password logins", pwc.get("/orders").status_code == 302)
c, r, _ = sign_in(app, sub="g-DIFFERENT", email="user@secureshop.local")
check("a different Google identity cannot claim an already-linked account", c.get_cookie("sid") is None)

# A linked account's configured local factor remains mandatory after Google verification.
app = make_app(**CFG)
row(app, "UPDATE users SET mfa_method='email' WHERE email='user@secureshop.local'")
c, r, _ = sign_in(app, sub="g-mfa", email="user@secureshop.local")
check("Google verification leaves an MFA-enabled local account pending",
      r.status_code == 302 and "/mfa" in r.headers["Location"] and c.get_cookie("sid") is None)
check("Google-pending session cannot access account routes", c.get("/account/").status_code == 302)
c.post("/mfa/verify/email", data={"code": last_code(app, "user@secureshop.local")})
check("local email factor completes Google sign-in", c.get("/account/").status_code == 200)
check("audit log records both Google and the local factor",
      bool(row(app, "SELECT 1 FROM security_events WHERE event='login_success' AND detail='google+email'")))

# 6. pre-hijack defence for unconfirmed accounts -----------------------------------------------------------------------
app = make_app(**CFG)
atk = app.test_client()
atk.post("/register", data={"email": "victim@gmail.com", "username": "attacker", "password": "Sneaky-pass-901"})
check("attacker pre-registered the victim's address (unconfirmed)", row(app, "SELECT confirmed FROM users WHERE email='victim@gmail.com'")[0]["confirmed"] == 0)
stale_login = app.test_client()
stale_login.post("/login", data={"email": "victim@gmail.com", "password": "Sneaky-pass-901"})
c, r, _ = sign_in(app, sub="g-victim", email="victim@gmail.com")
check("Google takeover invalidates a pending local-password MFA challenge",
      stale_login.get("/mfa/").status_code == 302)
complete_google_mfa(app, c, "victim@gmail.com")
u = row(app, "SELECT * FROM users WHERE email='victim@gmail.com'")[0]
check("real owner completes local MFA and gets the account", c.get("/orders").status_code == 200 and u["confirmed"] == 1)
bad = app.test_client().post("/login", data={"email": "victim@gmail.com", "password": "Sneaky-pass-901"})
check("the attacker's password no longer works", b"Incorrect" in bad.data)

# 7. disabled account ---------------------------------------------------------------------------------------------------
app = make_app(**CFG)
row(app, "UPDATE users SET active = 0 WHERE email='user@secureshop.local'")
c, r, _ = sign_in(app, sub="g-dis", email="user@secureshop.local")
check("disabled accounts cannot sign in with Google", c.get_cookie("sid") is None)

t.finish()
