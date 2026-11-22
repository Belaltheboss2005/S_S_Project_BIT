"""Email-code MFA and the pending-login state. Run: python tests/test_mfa.py"""
import hashlib
import re
import sqlite3
import time

import helpers
from helpers import Counter, full_login, last_code, make_app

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


def password_step(app, email=USER, pw=PW):
    c = app.test_client()
    r = c.post("/login", data={"email": email, "password": pw})
    return c, r


# 1. password alone is not a login ------------------------------------------------------
app = make_app()
c, r = password_step(app)
check("correct password redirects to the MFA step", r.status_code == 302 and "/mfa" in r.headers["Location"])
check("no auth cookie after password step", c.get_cookie("sid") is None)
with c.session_transaction() as state:
    challenge_token = state["pending_challenge"]
challenge = raw(app, "SELECT token_hash, kind FROM auth_challenges")[0]
check("pending MFA state is persisted server-side as a token hash",
      challenge["kind"] == "login" and challenge["token_hash"] == hashlib.sha256(challenge_token.encode()).hexdigest())
for url in ("/orders", "/account/", "/checkout", "/admin/"):
    check(f"password-only session cannot open {url}", c.get(url).status_code == 302)
check("MFA endpoints refuse anonymous visitors", app.test_client().post("/mfa/verify/email", data={"code": "123456"}).status_code == 403)
check("anonymous /mfa/ redirects to login", app.test_client().get("/mfa/").status_code == 302)

# A browser-held challenge token cannot advance the flow once its server-side record is gone.
challenge_app = make_app()
challenge_client, _ = password_step(challenge_app)
with challenge_client.session_transaction() as state:
    challenge_token = state["pending_challenge"]
raw(challenge_app, "DELETE FROM auth_challenges WHERE token_hash=?",
    (hashlib.sha256(challenge_token.encode()).hexdigest(),))
check("MFA route refuses a challenge without server-side state",
      challenge_client.get("/mfa/").status_code == 302)

# 2. first login: must enrol, email proof required ---------------------------------------
check("first-time user is asked to choose a method", b"Set up two-step verification" in c.get("/mfa/").data)
check("bad method value rejected", c.post("/mfa/setup/start", data={"method": "sms"}).status_code == 400)
c.post("/mfa/setup/start", data={"method": "email"})
check("setup sends a code to the account email", app.extensions["outbox"][-1]["to"] == USER)
r = c.post("/mfa/setup/confirm", data={"code": "000000"})
check("wrong setup code rejected", b"wrong or expired" in r.data and c.get_cookie("sid") is None)
r = c.post("/mfa/setup/confirm", data={"code": last_code(app)})
check("correct code completes enrolment and logs in", r.status_code == 302 and c.get("/orders").status_code == 200)
check("method saved as email", raw(app, "SELECT mfa_method FROM users WHERE email=?", (USER,))[0]["mfa_method"] == "email")
check("code is stored hashed, not in clear",
      last_code(app) not in raw(app, "SELECT code_hash FROM email_codes")[0]["code_hash"])

# 3. later logins: code is sent automatically ---------------------------------------------
n_before = len(app.extensions["outbox"])
c2, r = password_step(app)
check("login emails a code automatically", len(app.extensions["outbox"]) == n_before + 1)
good = last_code(app)
check("verify page shown", b"Enter your verification code" in c2.get("/mfa/").data)
wrong = "000000" if good != "000000" else "111111"
c2.post("/mfa/verify/email", data={"code": wrong})
check("wrong code does not log in", c2.get_cookie("sid") is None)
r = c2.post("/mfa/verify/email", data={"code": good})
check("right code logs in", r.status_code == 302 and c2.get("/orders").status_code == 200)

# 4. single use ------------------------------------------------------------------------------
c3, _ = password_step(app)
used = last_code(app)
c3.post("/mfa/verify/email", data={"code": used})
c3.post("/logout")
c4, _ = password_step(app)  # new login: the cooldown blocks a new mail, so age the old row
raw(app, "UPDATE email_codes SET created_at = created_at - 100")
c4.post("/mfa/resend")
r = c4.post("/mfa/verify/email", data={"code": used})
check("a used code cannot be replayed", c4.get_cookie("sid") is None)

# 5. expiry -----------------------------------------------------------------------------------
app = make_app()
full_login(app, USER, PW)  # enrol
c, _ = password_step(app)
raw(app, "UPDATE email_codes SET expires_at = ? WHERE used = 0", (int(time.time()) - 1,))
c.post("/mfa/verify/email", data={"code": last_code(app)})
check("expired code rejected", c.get_cookie("sid") is None)

# 6. attempt limit: 5 wrong guesses burn the code ---------------------------------------------
app = make_app()
full_login(app, USER, PW)
c, _ = password_step(app)
good = last_code(app)
wrong = "000000" if good != "000000" else "111111"
for _ in range(5):
    c.post("/mfa/verify/email", data={"code": wrong})
c.post("/mfa/verify/email", data={"code": good})
check("code is burned after 5 wrong attempts (even the right one fails)", c.get_cookie("sid") is None)

# 7. resend cooldown and invalidation of old code ------------------------------------------------
app = make_app()
full_login(app, USER, PW)
c, _ = password_step(app)
old = last_code(app)
c.post("/mfa/resend")
check("resend inside cooldown sends nothing new", last_code(app) == old and len(app.extensions["outbox"]) == 2)
raw(app, "UPDATE email_codes SET created_at = created_at - 100")
c.post("/mfa/resend")
new = last_code(app)
check("resend after cooldown sends a new mail", len(app.extensions["outbox"]) == 3)
if new != old:
    c.post("/mfa/verify/email", data={"code": old})
    check("older code stops working once a new one is issued", c.get_cookie("sid") is None)
c.post("/mfa/verify/email", data={"code": new})
check("newest code works", c.get("/orders").status_code == 200)

# 8. account-level lockout --------------------------------------------------------------------------
app = make_app()
full_login(app, USER, PW)
c, _ = password_step(app)
good = last_code(app)
wrong = "000000" if good != "000000" else "111111"
for _ in range(10):
    c.post("/mfa/verify/email", data={"code": wrong})
c, _ = password_step(app)
r = c.post("/mfa/verify/email", data={"code": last_code(app)}, follow_redirects=True)
check("10 failures lock the second factor even for the right code", c.get_cookie("sid") is None and b"Too many failed" in r.data)

# 9. pending state expires -----------------------------------------------------------------------------
app = make_app()
c, _ = password_step(app)
with c.session_transaction() as s:
    challenge_token = s["pending_challenge"]
raw(app, "UPDATE auth_challenges SET created_at=? WHERE token_hash=?",
    (int(time.time()) - 3600, hashlib.sha256(challenge_token.encode()).hexdigest()))
check("stale pending login is rejected", c.get("/mfa/").status_code == 302)

# 10. password-only attacker cannot enrol their own factor ------------------------------------------------
app = make_app()
full_login(app, USER, PW)  # victim already enrolled email MFA
atk, _ = password_step(app)  # attacker knows only the password
check("cannot start enrolment when MFA already set", atk.post("/mfa/setup/start", data={"method": "passkey"}).status_code == 403)
check("cannot open passkey registration page", atk.get("/mfa/setup/passkey").status_code == 403)
check("cannot request passkey registration options",
      atk.post("/mfa/passkey/register/options", json={}, headers={"X-Requested-With": "fetch"}).status_code == 403)
check("cannot confirm a setup code either", atk.get("/mfa/setup/confirm").status_code == 403)

# 11. first-time passkey choice still needs email proof first -------------------------------------------------
app = make_app()
c, _ = password_step(app)
c.post("/mfa/setup/start", data={"method": "passkey"})
check("passkey registration locked until email code entered", c.get("/mfa/setup/passkey").status_code == 403)
check("...options endpoint locked too",
      c.post("/mfa/passkey/register/options", json={}, headers={"X-Requested-With": "fetch"}).status_code == 403)
c.post("/mfa/setup/confirm", data={"code": last_code(app)})
check("after the email code, passkey page opens", c.get("/mfa/setup/passkey").status_code == 200)

# 12. changing method from account page ------------------------------------------------------------------------
app = make_app()
c = full_login(app, USER, PW)
r = c.post("/mfa/switch", data={"method": "passkey", "password": "wrong-password"})
check("switch needs the current password", r.status_code == 302 and c.get("/mfa/setup/passkey").status_code == 403)
r = c.post("/mfa/switch", data={"method": "passkey", "password": PW})
check("switch with password opens passkey registration", c.get("/mfa/setup/passkey").status_code == 200)
other = full_login(app, USER, PW)  # second device
app2 = make_app()
d1 = full_login(app2, USER, PW)
d2 = full_login(app2, USER, PW)
d1.post("/mfa/switch", data={"method": "email", "password": PW})
check("switching to the same email method is a no-op", d1.get("/orders").status_code == 200)

# 13. registration IS the setup: no confirm link, the emailed code confirms the address ---------------------------------------
app = make_app()
c = app.test_client()
r = c.post("/register", data={"email": "new@x.co", "username": "newbie", "password": "Pass-phrase-4821"})
check("register redirects into the MFA setup page", r.status_code == 302 and "/mfa" in r.headers["Location"])
check("the old /confirm/<token> step no longer exists", c.get("/confirm/anything").status_code == 404)
check("account starts unconfirmed with no method", raw(app, "SELECT confirmed, mfa_method FROM users WHERE email='new@x.co'")[0]["confirmed"] == 0)
check("unconfirmed account has no session", c.get("/orders").status_code == 302)
c.post("/mfa/setup/start", data={"method": "email"})
c.post("/mfa/setup/confirm", data={"code": "000000"})
check("wrong code leaves the account unconfirmed and logged out",
      raw(app, "SELECT confirmed FROM users WHERE email='new@x.co'")[0]["confirmed"] == 0 and c.get("/orders").status_code == 302)
c.post("/mfa/setup/confirm", data={"code": last_code(app, "new@x.co")})
u = raw(app, "SELECT confirmed, mfa_method FROM users WHERE email='new@x.co'")[0]
check("right code confirms the account and saves the method", u["confirmed"] == 1 and u["mfa_method"] == "email")
check("...and logs the new user in", c.get("/orders").status_code == 200)

# passkey path at registration: email still proven first, and that is what confirms the account
c = app.test_client()
c.post("/register", data={"email": "pk@x.co", "username": "pkuser", "password": "Pass-phrase-4821"})
c.post("/mfa/setup/start", data={"method": "passkey"})
check("passkey signup: registration page locked until the email code is entered", c.get("/mfa/setup/passkey").status_code == 403)
c.post("/mfa/setup/confirm", data={"code": last_code(app, "pk@x.co")})
check("passkey signup: opens after the emailed code", c.get("/mfa/setup/passkey").status_code == 200)
check("passkey signup: not confirmed or logged in until the passkey exists",
      raw(app, "SELECT confirmed FROM users WHERE email='pk@x.co'")[0]["confirmed"] == 0 and c.get("/orders").status_code == 302)

# squatting: an attacker registers someone else's address first, then the real owner registers
app = make_app()
squat = app.test_client()
squat.post("/register", data={"email": "owner@x.co", "username": "squatter", "password": "SquatterPw1!"})
old_pending = app.test_client()
old_pending.post("/login", data={"email": "owner@x.co", "password": "SquatterPw1!"})
owner = app.test_client()
r = owner.post("/register", data={"email": "owner@x.co", "username": "realowner", "password": "Real-person-pw-77"})
check("real owner can still register an address a squatter reserved", r.status_code == 302 and "/mfa" in r.headers["Location"])
check("re-registering an unconfirmed account invalidates its old MFA challenge",
      old_pending.get("/mfa/").status_code == 302)
check("the squatter's password stopped working", b"Incorrect" in app.test_client().post("/login", data={"email": "owner@x.co", "password": "SquatterPw1!"}).data)
owner.post("/mfa/setup/start", data={"method": "email"})
owner.post("/mfa/setup/confirm", data={"code": last_code(app, "owner@x.co")})
check("owner finishes setup with the emailed code", owner.get("/orders").status_code == 200)
hash_before = raw(app, "SELECT password_hash FROM users WHERE email='owner@x.co'")[0]["password_hash"]
thief = app.test_client()
thief.post("/register", data={"email": "owner@x.co", "username": "thief", "password": "ThiefPw1234!x"})
check("a CONFIRMED address can no longer be re-registered by anyone",
      raw(app, "SELECT password_hash FROM users WHERE email='owner@x.co'")[0]["password_hash"] == hash_before
      and b"Incorrect" in app.test_client().post("/login", data={"email": "owner@x.co", "password": "ThiefPw1234!x"}).data)
sq = app.test_client()
sq.post("/login", data={"email": "owner@x.co", "password": "Real-person-pw-77"})
check("squatter cannot finish setup: the code goes to the real inbox only", sq.get("/orders").status_code == 302)

# a mail-server failure must not strand or crash the user
app = make_app(MAIL_FAIL=True)
c = app.test_client()
c.post("/register", data={"email": "mf@x.co", "username": "mailfail", "password": "Pass-phrase-4821"})
r = c.post("/mfa/setup/start", data={"method": "email"}, follow_redirects=True)
check("mail failure shows a friendly error (no crash)", r.status_code == 200 and b"could not send the email" in r.data)
check("no unusable code is left in the database", raw(app, "SELECT COUNT(*) c FROM email_codes")[0]["c"] == 0)
check("mail failure is recorded in the audit log", len(raw(app, "SELECT 1 FROM security_events WHERE event='mail_failed'")) == 1)
app.config["MAIL_FAIL"] = False
r = c.post("/mfa/setup/confirm", data={"resend": "1"}, follow_redirects=True)
check("the user can retry immediately once mail works (no stuck cooldown)", len(app.extensions.get("outbox", [])) == 1)
c.post("/mfa/setup/confirm", data={"code": last_code(app, "mf@x.co")})
check("...and finish setup", c.get("/orders").status_code == 200)

t.finish()
