"""M1 hardening: CSRF, login throttling, password policy, anti-enumeration, recovery codes,
verified password reset, impossible-travel alerts and the production/HTTPS profile.
Run: python tests/test_m1_hardening.py"""
import glob
import os
import re
import sqlite3
import time

import helpers
from helpers import ROOT, Counter, full_login, last_code, make_app
from identity.password_hash import PASSWORD_HASH_METHOD, generate_password_hash

t = Counter()
check = t.check
USER, PW = "user@secureshop.local", "User#12345"


def raw(app, sql, args=()):
    con = sqlite3.connect(app.db_path)
    con.row_factory = sqlite3.Row
    out = con.execute(sql, args).fetchall()
    con.commit()
    con.close()
    return out


def token_of(client, url="/login", **kw):
    page = client.get(url, **kw).get_data(as_text=True)
    return re.search(r'name="csrf-token" content="([^"]+)"', page).group(1)


def outbox(app):
    return app.extensions.get("outbox", [])


# ============================================================================ 1. CSRF
app = make_app(CSRF_ENABLED=True)
c = app.test_client()
r = c.post("/login", data={"email": USER, "password": PW})
check("CSRF: POST without a token is refused (400)", r.status_code == 400)
check("CSRF: refusal is written to the audit log",
      len(raw(app, "SELECT 1 FROM security_events WHERE event='csrf_blocked'")) == 1)
tok = token_of(c)
check("CSRF: wrong token refused", c.post("/login", data={"email": USER, "password": PW, "csrf_token": tok[:-2] + "xx"}).status_code == 400)
check("CSRF: another browser's token refused",
      c.post("/login", data={"email": USER, "password": PW, "csrf_token": token_of(app.test_client())}).status_code == 400)
r = c.post("/login", data={"email": USER, "password": PW, "csrf_token": tok},
           headers={"Origin": "https://evil.example"})
check("CSRF: valid token but cross-site Origin refused", r.status_code == 400)
check("CSRF: Origin 'null' (sandboxed iframe) refused",
      c.post("/login", data={"email": USER, "password": PW, "csrf_token": tok}, headers={"Origin": "null"}).status_code == 400)
r = c.post("/login", data={"email": USER, "password": PW, "csrf_token": tok}, headers={"Origin": "http://localhost"})
check("CSRF: same-origin request with the right token works", r.status_code == 302 and "/mfa" in r.headers["Location"])
check("CSRF: the token also arrives as a header (JSON API)",
      c.post("/mfa/passkey/auth/options", json={}, headers={"X-Requested-With": "fetch"}).status_code == 400
      and c.post("/mfa/passkey/auth/options", json={},
                 headers={"X-Requested-With": "fetch", "X-CSRF-Token": tok}).status_code != 400)
# finish the login, then make sure the pre-login token is dead
c.post("/mfa/setup/start", data={"method": "email", "csrf_token": tok})
c.post("/mfa/setup/confirm", data={"code": last_code(app, USER), "csrf_token": tok})
check("CSRF: logged in through the protected forms", c.get("/orders").status_code == 200)
r = c.post("/account/", data={"action": "revoke_others", "csrf_token": tok})
check("CSRF: token from before login stops working after login (rotation)", r.status_code == 400)
new_tok = token_of(c, "/account/")
check("CSRF: fresh token after login works", c.post("/account/", data={"action": "revoke_others", "csrf_token": new_tok}).status_code == 302)
check("CSRF: forged checkout without token refused", c.post("/checkout").status_code == 400)
check("CSRF: forged logout without token refused", c.post("/logout").status_code == 400)
check("CSRF: GET requests need no token", c.get("/").status_code == 200)

missing = []
for path in glob.glob(os.path.join(ROOT, "templates", "**", "*.html"), recursive=True):
    html = open(path, encoding="utf-8").read()
    for m in re.finditer(r"<form\b[^>]*>(.*?)</form>", html, flags=re.S | re.I):
        if 'method="post"' in m.group(0).lower() and 'name="csrf_token"' not in m.group(1):
            missing.append(os.path.relpath(path, ROOT))
check("CSRF: every POST form in every template carries the token", not missing)
if missing:
    print("   missing in:", missing)
check("CSRF: passkey.js sends the X-CSRF-Token header",
      "X-CSRF-Token" in open(os.path.join(ROOT, "static", "js", "passkey.js"), encoding="utf-8").read())

# ============================================================================ 2. login throttling
app = make_app()
IP_A = {"REMOTE_ADDR": "198.51.100.10"}
for i in range(5):
    app.test_client().post("/login", data={"email": USER, "password": f"wrong-{i}"}, environ_overrides=IP_A)
r = app.test_client().post("/login", data={"email": USER, "password": PW}, environ_overrides=IP_A)
check("throttle: 6th try is refused even with the CORRECT password (429)", r.status_code == 429 and b"Too many failed" in r.data)
r = app.test_client().post("/login", data={"email": USER, "password": PW}, environ_overrides={"REMOTE_ADDR": "203.0.113.50"})
check("throttle: the per-account lock applies from other IPs too (distributed guessing)", r.status_code == 429)
for i in range(5):
    app.test_client().post("/login", data={"email": "nobody@nowhere.io", "password": f"x{i}"}, environ_overrides=IP_A)
r2 = app.test_client().post("/login", data={"email": "nobody@nowhere.io", "password": "x"}, environ_overrides=IP_A)
check("throttle: a NON-existent address locks identically (no enumeration via lockout)",
      r2.status_code == 429 and r2.data.count(b"Too many failed") == 1)
r = app.test_client().post("/login", data={"email": "admin@secureshop.local", "password": "Admin#12345"}, environ_overrides=IP_A)
check("throttle: other accounts from the same IP still work below the IP limit", r.status_code == 302)
raw(app, "UPDATE security_events SET ts = ts - 3600 WHERE event = 'login_failed'")
r = app.test_client().post("/login", data={"email": USER, "password": PW}, environ_overrides=IP_A)
check("throttle: the lock is temporary (expires after the window)", r.status_code == 302)

app = make_app()
SPRAY = {"REMOTE_ADDR": "192.0.2.77"}
for i in range(20):
    app.test_client().post("/login", data={"email": f"victim{i}@x.io", "password": "Summer2026!"}, environ_overrides=SPRAY)
r = app.test_client().post("/login", data={"email": USER, "password": PW}, environ_overrides=SPRAY)
check("throttle: password spraying from one IP is cut off after 20 failures", r.status_code == 429)
r = app.test_client().post("/login", data={"email": USER, "password": PW}, environ_overrides={"REMOTE_ADDR": "192.0.2.78"})
check("throttle: ...without locking the account for everybody else", r.status_code == 302)

app = make_app(REGISTER_IP_MAX=3)
for i in range(3):
    app.test_client().post("/register", data={"email": f"bot{i}@x.io", "username": f"bot{i}x", "password": "Long-enough-pw-1"})
r = app.test_client().post("/register", data={"email": "bot9@x.io", "username": "bot9x", "password": "Long-enough-pw-1"})
check("throttle: mass registration from one IP is limited", r.status_code == 429)

# ============================================================================ 3. password policy
app = make_app()
with app.test_request_context():
    from identity import passwords
    P = passwords.problem
    check("policy: 11 characters rejected", P("Abcdefgh1!x") is not None)
    check("policy: 129 characters rejected", P("a1-" * 43) is not None)
    check("policy: repeated character rejected", P("aaaaaaaaaaaaaaa") is not None)
    check("policy: keyboard run rejected", P("qwertyuiopasdf") is not None)
    check("policy: number run rejected", P("123456789012") is not None)
    check("policy: common password rejected", P("password1234") is not None)
    check("policy: password containing the username rejected", P("alice-is-great-99", username="alice") is not None)
    check("policy: password containing the email name rejected", P("bob.smith2026!!", email="bob.smith@x.io") is not None)
    check("policy: site name rejected", P("MySecureShop2026") is not None)
    check("policy: a long passphrase with no symbols is ACCEPTED (no composition rules)",
          P("violet tractor sandwich", email="a@b.co", username="alice") is None)
    check("policy: unicode and spaces accepted", P("ñandú volador  ☂ 42") is None)

    # HIBP k-anonymity: only the 5-char prefix is sent; the breach count is parsed from the suffix list
    import hashlib
    import requests
    sent = {}

    class FakeResp:
        def __init__(self, text):
            self.text = text

        def raise_for_status(self):
            pass

    target = "violet tractor sandwich"
    digest = hashlib.sha1(target.encode()).hexdigest().upper()
    real_get = requests.get

    def fake_get(url, **kw):
        sent["url"] = url
        return FakeResp(f"0000000000000000000000000000000000A:3\r\n{digest[5:]}:1234\r\n")

    requests.get = fake_get
    app.config["PASSWORD_BREACH_CHECK"] = True
    msg = P(target)
    check("HIBP: breached password rejected with the breach count", msg is not None and "1,234" in msg)
    check("HIBP: only the first 5 hex chars of the SHA-1 leave the server",
          sent["url"].endswith("/range/" + digest[:5]) and digest[5:] not in sent["url"] and target not in sent["url"])

    def down(url, **kw):
        raise requests.ConnectionError("offline")

    requests.get = down
    check("HIBP: service down -> check skipped, sign-up not blocked (fail-open, logged)", P(target) is None)
    requests.get = real_get
    app.config["PASSWORD_BREACH_CHECK"] = False

r = app.test_client().post("/register", data={"email": "short@x.io", "username": "shorty", "password": "Pass1234!"})
check("policy: registration enforces it", b"at least 12" in r.data)
u = full_login(app, USER, PW)
r = u.post("/account/", data={"action": "password", "current_password": PW, "new_password": "password1234"}, follow_redirects=True)
check("policy: password change enforces it", b"commonly used" in r.data)

# ============================================================================ 4. registration enumeration
app = make_app()
new = app.test_client()
r_new = new.post("/register", data={"email": "fresh@x.io", "username": "fresh1", "password": "Long-enough-pw-1"})
dup = app.test_client()
r_dup = dup.post("/register", data={"email": USER, "username": "someone", "password": "Long-enough-pw-1"})
check("enumeration: taken address gets the same redirect as a new one",
      r_new.status_code == r_dup.status_code == 302 and r_new.headers["Location"] == r_dup.headers["Location"])
p_new, p_dup = new.get("/mfa/").get_data(as_text=True), dup.get("/mfa/").get_data(as_text=True)
strip = lambda s: re.sub(r'content="[^"]+"|value="[^"]{30,}"', "", s)  # ignore per-session CSRF tokens
check("enumeration: ...and the very same next page", strip(p_new) == strip(p_dup))
n = len(outbox(app))
r = dup.post("/mfa/setup/start", data={"method": "email"})
check("enumeration: the decoy flow continues like a real one", r.status_code == 302 and "/mfa/setup/confirm" in r.headers["Location"])
mail = outbox(app)[-1]
check("enumeration: the real owner gets a notice email, never a code",
      len(outbox(app)) == n + 1 and mail["to"] == USER and "already have an account" in mail["body"]
      and not re.search(r"\b\d{6}\b", mail["body"]))
page = dup.get("/mfa/setup/confirm").get_data(as_text=True)
check("enumeration: code page looks like the real one", "Confirm your email" in page and "u***@secureshop.local" in page)
r = dup.post("/mfa/setup/confirm", data={"code": "123456"})
check("enumeration: decoy codes always fail", b"wrong or expired" in r.data and dup.get("/orders").status_code == 302)
dup2 = app.test_client()
dup2.post("/register", data={"email": USER, "username": "again", "password": "Long-enough-pw-1"})
n = len(outbox(app))
dup2.post("/mfa/setup/start", data={"method": "email"})
check("enumeration: owner notice is rate-limited (no mail-bombing)", len(outbox(app)) == n)
check("enumeration: the owner's account was not touched",
      b"Incorrect" in app.test_client().post("/login", data={"email": USER, "password": "Long-enough-pw-1"}).data)

t0 = time.perf_counter()
app.test_client().post("/login", data={"email": "ghost@nowhere.io", "password": "whatever-123"})
t_unknown = time.perf_counter() - t0
t0 = time.perf_counter()
app.test_client().post("/login", data={"email": "admin@secureshop.local", "password": "whatever-123"})
t_known = time.perf_counter() - t0
check("enumeration: unknown email still pays the password-hash cost (timing)", t_unknown > t_known * 0.4)

# ============================================================================ 5. recovery codes
app = make_app()
u = full_login(app, USER, PW)
r = u.post("/account/", data={"action": "recovery_codes", "password": "wrong"}, follow_redirects=True)
check("recovery: generating codes requires the password", b"Password is incorrect" in r.data)
r = u.post("/account/", data={"action": "recovery_codes", "password": PW})
codes = re.findall(r"<code>([A-Z0-9]{5}-[A-Z0-9]{5})</code>", r.get_data(as_text=True))
check("recovery: 10 codes shown once", len(codes) == 10 and len(set(codes)) == 10)
check("recovery: page is not cached", r.headers.get("Cache-Control") == "no-store")
stored = [x["code_hash"] for x in raw(app, "SELECT code_hash FROM recovery_codes")]
expected_hash_prefix = "scrypt:" if PASSWORD_HASH_METHOD == "scrypt" else PASSWORD_HASH_METHOD + "$"
check("recovery: stored as salted password hashes, never in clear",
    len(stored) == 10 and all(h.startswith(expected_hash_prefix) for h in stored) and not any(c in "".join(stored) for c in codes))
check("recovery: codes are not shown again on the account page", codes[0].encode() not in u.get("/account/").data)


def to_mfa_step(app):
    c = app.test_client()
    c.post("/login", data={"email": USER, "password": PW})
    return c


c = to_mfa_step(app)
check("recovery: the option is offered on the second-factor page", b"Use a recovery code" in c.get("/mfa/").data)
r = c.post("/mfa/verify/recovery", data={"recovery_code": "AAAAA-AAAAA"})
check("recovery: a wrong code does not log in", c.get("/orders").status_code == 302)
check("recovery: a wrong code counts towards the MFA lockout",
      len(raw(app, "SELECT 1 FROM security_events WHERE event='mfa_failed' AND detail='recovery_code'")) == 1)
r = c.post("/mfa/verify/recovery", data={"recovery_code": codes[0].lower().replace("-", " ")}, follow_redirects=True)
check("recovery: a valid code logs in (case/spacing forgiven)", c.get("/orders").status_code == 200 and b"9 left" in r.data)
check("recovery: the owner is emailed when a code is used", "recovery code was used" in outbox(app)[-1]["subject"])
c2 = to_mfa_step(app)
c2.post("/mfa/verify/recovery", data={"recovery_code": codes[0]})
check("recovery: each code works only once", c2.get("/orders").status_code == 302)
check("recovery: password alone cannot reach the recovery form",
      app.test_client().post("/mfa/verify/recovery", data={"recovery_code": codes[1]}).status_code == 403)
u.post("/account/", data={"action": "recovery_codes", "password": PW})
c3 = to_mfa_step(app)
c3.post("/mfa/verify/recovery", data={"recovery_code": codes[1]})
check("recovery: generating a new set invalidates the old codes", c3.get("/orders").status_code == 302)

# ============================================================================ 6. verified password reset
app = make_app()
u = full_login(app, USER, PW)
codes = re.findall(r"<code>([A-Z0-9]{5}-[A-Z0-9]{5})</code>",
                   u.post("/account/", data={"action": "recovery_codes", "password": PW}).get_data(as_text=True))
check("reset: login page links to it", b"Forgot your password?" in app.test_client().get("/login").data)

ghost = app.test_client()
n = len(outbox(app))
r_ghost = ghost.post("/reset/", data={"email": "ghost@nowhere.io"}, follow_redirects=True)
real = app.test_client()
r_real = real.post("/reset/", data={"email": USER}, follow_redirects=True)
check("reset: unknown and real addresses get the same page and message",
      b"If an account exists" in r_ghost.data and b"If an account exists" in r_real.data
      and b"Enter the code from your email" in r_ghost.data and b"Enter the code from your email" in r_real.data)
check("reset: a code is emailed only to the real account", len(outbox(app)) == n + 1 and outbox(app)[-1]["to"] == USER)
check("reset: resend answers identically for both",
      ghost.post("/reset/verify", data={"resend": "1"}, follow_redirects=True).data.count(b"moment ago") == 1
      and real.post("/reset/verify", data={"resend": "1"}, follow_redirects=True).data.count(b"moment ago") == 1)
check("reset: ghost codes always fail", b"wrong or expired" in ghost.post("/reset/verify", data={"code": "123456"}).data)
check("reset: step 2 cannot be opened without the emailed code",
      app.test_client().get("/reset/new").status_code == 302 and real.get("/reset/new").status_code == 302)
r = real.post("/reset/verify", data={"code": last_code(app, USER)})
check("reset: correct emailed code leads to step 2", r.status_code == 302 and "/reset/new" in r.headers["Location"])
r = real.post("/reset/new", data={"recovery_code": "ZZZZZ-ZZZZZ", "new_password": "Brand-new-pass-77"})
check("reset: email code ALONE is not enough (wrong recovery code refused)", b"not valid" in r.data)
check("reset: ...and the password was not changed",
      b"Incorrect" in app.test_client().post("/login", data={"email": USER, "password": "Brand-new-pass-77"}).data)
r = real.post("/reset/new", data={"recovery_code": codes[0], "new_password": "short"})
check("reset: new password must meet the policy", b"at least 12" in r.data)
r = real.post("/reset/new", data={"recovery_code": codes[0], "new_password": "Brand-new-pass-77"})
check("reset: email code + recovery code resets the password", r.status_code == 302 and "/login" in r.headers["Location"])
check("reset: every existing session was signed out", u.get("/orders").status_code == 302)
check("reset: old password no longer works",
      b"Incorrect" in app.test_client().post("/login", data={"email": USER, "password": PW}).data)
check("reset: owner notified", "password was reset" in outbox(app)[-1]["subject"])
c = app.test_client()
r = c.post("/login", data={"email": USER, "password": "Brand-new-pass-77"})
check("reset: new password still needs the second factor", r.status_code == 302 and "/mfa" in r.headers["Location"]
      and c.get("/orders").status_code == 302)

app = make_app()
full_login(app, USER, PW)  # has MFA, but no recovery codes
c = app.test_client()
c.post("/reset/", data={"email": USER})
c.post("/reset/verify", data={"code": last_code(app, USER)})
r = c.get("/reset/new")
check("reset: without recovery codes there is no self-service reset (help desk with ID check)",
      b"contact SecureShop support" in r.data and b"new_password" not in r.data)

# ============================================================================ 7. impossible travel
app = make_app()
HOME, HOME2, FAR = ({"REMOTE_ADDR": ip} for ip in ("10.20.0.5", "10.20.0.99", "203.0.113.9"))
c = full_login(app, USER, PW, net=HOME)
c.get("/orders", environ_overrides=HOME2)
events = [e["event"] for e in raw(app, "SELECT event FROM security_events ORDER BY id")]
check("travel: an IP change within the session is logged", "session_ip_changed" in events)
check("travel: a nearby change (same /16) is not flagged", "impossible_travel_suspected" not in events)
n = len(outbox(app))
r = c.get("/orders", environ_overrides=FAR)
check("travel: a jump to a distant network within minutes is flagged",
      len(raw(app, "SELECT 1 FROM security_events WHERE event='impossible_travel_suspected'")) == 1)
check("travel: default action alerts but keeps the session (Wi-Fi to mobile is common)", r.status_code == 200)
check("travel: the user is emailed", len(outbox(app)) == n + 1 and "unusual sign-in" in outbox(app)[-1]["subject"])
c.get("/orders", environ_overrides=HOME)
check("travel: only one email per session", len(outbox(app)) == n + 1)
check("travel: account page shows each session's last IP", b"10.20.0.5" in c.get("/account/", environ_overrides=HOME).data)

app = make_app(TRAVEL_ACTION="revoke")
c = full_login(app, USER, PW, net=HOME)
r = c.get("/orders", environ_overrides=FAR)
check("travel: TRAVEL_ACTION=revoke ends the session", r.status_code == 302 and c.get("/orders").status_code == 302)

app = make_app()
c = full_login(app, USER, PW, net=HOME)
raw(app, "UPDATE sessions SET last_seen = strftime('%s','now') - 1200")  # 20 min idle < 30 min timeout
c.get("/orders", environ_overrides=FAR)
check("travel: a distant change after a long gap is logged but not flagged",
      len(raw(app, "SELECT 1 FROM security_events WHERE event='impossible_travel_suspected'")) == 0)

# ============================================================================ 8. production / HTTPS profile
from config import validate_production  # noqa: E402

dev = make_app()
problems = validate_production(dev.config)
check("production check: the dev setup is reported unsafe", len(problems) >= 4)
try:
    make_app(APP_ENV="production", SECRET_KEY_FROM_ENV=False)
    started = True
except RuntimeError as exc:
    started = False
    msg = str(exc)
check("production check: app refuses to start with an unsafe production config",
      not started and "SESSION_COOKIE_SECURE" in msg and "SECRET_KEY" in msg)
SAFE = dict(APP_ENV="production", SECRET_KEY="k" * 64, SECRET_KEY_FROM_ENV=True, SESSION_COOKIE_SECURE=True,
            WEBAUTHN_RP_ID="shop.example.com", WEBAUTHN_ORIGIN="https://shop.example.com",
            SMTP_HOST="smtp.gmail.com", CSRF_ENABLED=True)
prod = make_app(SEED_DEMO=False, **SAFE)
raw(prod, "INSERT INTO users (email, username, password_hash, role, confirmed, credit_cents)"
          " VALUES (?, ?, ?, 'user', 1, 10000)",
    (USER, "production_test_user", generate_password_hash(PW)))
check("production check: a safe config starts", prod is not None)
check("production check: CSRF cannot be switched off", any("CSRF" in p for p in validate_production({**SAFE, "CSRF_ENABLED": False})))
HTTPS = {"base_url": "https://localhost"}
c = prod.test_client()
r = c.get("/", **HTTPS)
check("HTTPS: HSTS header sent", r.headers.get("Strict-Transport-Security", "").startswith("max-age=31536000"))
# full login through the CSRF-protected forms, over HTTPS (production keeps CSRF on)
c2 = prod.test_client()
tok = token_of(c2, "/login", **HTTPS)
c2.post("/login", data={"email": USER, "password": PW, "csrf_token": tok}, **HTTPS)
c2.post("/mfa/setup/start", data={"method": "email", "csrf_token": tok}, **HTTPS)
c2.post("/mfa/setup/confirm", data={"code": last_code(prod, USER), "csrf_token": tok}, **HTTPS)
check("HTTPS: full login works in the production profile", c2.get("/orders", **HTTPS).status_code == 200)
cookie = c2.get_cookie("__Host-sid")
check("HTTPS: login cookie uses the __Host- prefix with Secure, HttpOnly, SameSite=Strict",
      cookie is not None and cookie.secure and cookie.http_only and cookie.same_site == "Strict")
check("HTTPS: no cookie named plain 'sid' in production", c2.get_cookie("sid") is None)

# ============================================================================ 9. M1 logic fixes ported onto the M3 challenge flow

# A correct password resets only the per-email failure count; the per-IP spray count remains.
app = make_app()
IP_RESET = {"REMOTE_ADDR": "192.0.2.90"}
c = app.test_client()
for i in range(4):
    c.post("/login", data={"email": USER, "password": f"typo-{i}"}, environ_overrides=IP_RESET)
c.post("/login", data={"email": USER, "password": PW}, environ_overrides=IP_RESET)
c.post("/login", data={"email": USER, "password": "one-more-typo"}, environ_overrides=IP_RESET)
r = c.post("/login", data={"email": USER, "password": PW}, environ_overrides=IP_RESET)
check("regression: one typo after a correct password does not inherit earlier failures",
      r.status_code == 302)
for i in range(5):
    c.post("/login", data={"email": USER, "password": f"guess-{i}"}, environ_overrides=IP_RESET)
check("regression: failures after the latest correct password still trigger account lockout",
      c.post("/login", data={"email": USER, "password": PW},
             environ_overrides=IP_RESET).status_code == 429)

app = make_app()
IP_SPRAY = {"REMOTE_ADDR": "192.0.2.91"}
for i in range(19):
    app.test_client().post("/login", data={"email": f"spray{i}@x.io", "password": "wrong"},
                           environ_overrides=IP_SPRAY)
check("regression: a successful password does not reset the per-IP spray counter",
      app.test_client().post("/login", data={"email": USER, "password": PW},
                             environ_overrides=IP_SPRAY).status_code == 302)
app.test_client().post("/login", data={"email": "last-spray@x.io", "password": "wrong"},
                       environ_overrides=IP_SPRAY)
check("regression: the IP remains blocked after its owner logs in successfully",
      app.test_client().post(
          "/login", data={"email": "admin@secureshop.local", "password": "Admin#12345"},
          environ_overrides=IP_SPRAY,
      ).status_code == 429)

# Do not let truncation turn an overlong password/email into a valid credential.
app = make_app()
long_pw = "Qx7-" + "vT9k" * 31
owner = full_login(app, USER, PW)
owner.post("/account/", data={
    "action": "password", "current_password": PW, "new_password": long_pw,
})
r = app.test_client().post(
    "/login", data={"email": USER, "password": long_pw + "WRONG-EXTRA"},
)
check("regression: an overlong password that begins with the correct password is refused",
      b"Incorrect email or password" in r.data)
check("regression: the exact maximum-length password still works",
      app.test_client().post("/login", data={"email": USER, "password": long_pw}).status_code == 302)

app = make_app()
long_email = "a" * 249 + "@x.io"
assert len(long_email) == 254
raw(app, "UPDATE users SET email = ? WHERE email = ?", (long_email, USER))
r = app.test_client().post(
    "/login", data={"email": long_email + "x", "password": PW},
)
check("regression: an overlong email is refused instead of being truncated to a match",
      b"Incorrect email or password" in r.data)

# A disabled account's decoy page must use the address typed by the visitor, not account state.
app = make_app()
raw(app, "UPDATE users SET active = 0 WHERE email = ?", (USER,))
decoy_client = app.test_client()
decoy_client.post("/register", data={
    "email": USER, "username": "probe1", "password": "Long-enough-pw-1",
})
decoy_page = decoy_client.get("/mfa/setup/confirm").get_data(as_text=True)
check("regression: a disabled account's decoy masks the entered email consistently",
      "u***@secureshop.local" in decoy_page)

# Password changes and resets invalidate outstanding server-side MFA login challenges.
app = make_app()
owner = full_login(app, USER, PW)
pending_login = app.test_client()
pending_login.post("/login", data={"email": USER, "password": PW})
old_login_code = last_code(app, USER)
owner.post("/account/", data={
    "action": "password", "current_password": PW, "new_password": "Changed-pass-2026",
})
r = pending_login.post("/mfa/verify/email", data={"code": old_login_code})
check("regression: changing a password invalidates an already-pending MFA login",
      r.status_code == 403 and pending_login.get("/orders").status_code == 302)

app = make_app()
owner = full_login(app, USER, PW)
codes_page = owner.post("/account/", data={"action": "recovery_codes", "password": PW})
recovery_codes = re.findall(r"<code>([A-Z0-9]{5}-[A-Z0-9]{5})</code>",
                            codes_page.get_data(as_text=True))
pending_login = app.test_client()
pending_login.post("/login", data={"email": USER, "password": PW})
old_login_code = last_code(app, USER)
reset_client = app.test_client()
reset_client.post("/reset/", data={"email": USER})
reset_client.post("/reset/verify", data={"code": last_code(app, USER)})
reset_client.post("/reset/new", data={
    "recovery_code": recovery_codes[0], "new_password": "After-reset-pw-88",
})
r = pending_login.post("/mfa/verify/email", data={"code": old_login_code})
check("regression: resetting a password invalidates an already-pending MFA login",
      r.status_code == 403 and pending_login.get("/orders").status_code == 302)

# CSRF refusals explain the reason, including for JSON clients.
app = make_app(CSRF_ENABLED=True)
csrf_client = app.test_client()
r = csrf_client.post("/login", data={"email": USER, "password": PW})
check("regression: a missing CSRF token explains that the form expired",
      r.status_code == 400 and b"This form has expired" in r.data)
token = token_of(csrf_client)
r = csrf_client.post(
    "/login", data={"email": USER, "password": PW, "csrf_token": token},
    headers={"Origin": "https://evil.example"},
)
check("regression: a foreign Origin explains why the request was blocked",
      r.status_code == 400 and b"came from another website" in r.data)
r = csrf_client.post("/mfa/passkey/auth/options", json={}, headers={"X-Requested-With": "fetch"})
check("regression: JSON CSRF failures receive JSON errors",
      r.status_code == 400 and r.is_json)

t.finish()
