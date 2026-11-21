"""Cookie-theft scenarios for the bound server-side sessions. Run: python tests/test_sessions.py"""
import os
import sqlite3
import sys
import tempfile
import time

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.join(HERE, ".."))
os.chdir(os.path.join(HERE, ".."))

import helpers

UA_VICTIM = {"User-Agent": "Mozilla/5.0 (victim laptop) Firefox/130"}
UA_THIEF = {"User-Agent": "Mozilla/5.0 (attacker) Chrome/131"}
NET_HOME = {"REMOTE_ADDR": "198.51.100.20"}
NET_SAME24 = {"REMOTE_ADDR": "198.51.100.99"}
NET_OTHER = {"REMOTE_ADDR": "203.0.113.7"}
COOKIE = "sid"

ok = fail = 0


def check(name, cond):
    global ok, fail
    if cond:
        ok += 1
        print("PASS", name)
    else:
        fail += 1
        print("FAIL", name)


def make_app(**overrides):
    app = helpers.make_app(**overrides)
    return app, app.db_path


def login(app, email="user@secureshop.local", password="User#12345", headers=UA_VICTIM, net=NET_HOME):
    return helpers.full_login(app, email, password, headers=headers, net=net)


def get(c, url, headers=UA_VICTIM, net=NET_HOME):
    return c.get(url, headers=headers, environ_overrides=net)


def stolen_copy(app, victim):
    """A fresh browser that has been handed the victim's cookie value and nothing else."""
    thief = app.test_client()
    thief.set_cookie(COOKIE, victim.get_cookie(COOKIE).value)
    return thief


def raw(path, sql, args=()):
    con = sqlite3.connect(path)
    con.row_factory = sqlite3.Row
    cur = con.execute(sql, args)
    out = cur.fetchall()
    con.commit()
    con.close()
    return out


# 0. additive migration for a database created before session metadata columns -----------
legacy_path = os.path.join(tempfile.mkdtemp(), "legacy.db")
legacy = sqlite3.connect(legacy_path)
legacy.execute("CREATE TABLE sessions (id INTEGER PRIMARY KEY, token_hash TEXT NOT NULL)")
legacy.execute("INSERT INTO sessions (token_hash) VALUES ('preserved-session')")
# email_codes as it was before password reset existed: the CHECK has no 'reset' purpose
legacy.execute("CREATE TABLE users (id INTEGER PRIMARY KEY, email TEXT)")
legacy.execute("INSERT INTO users (id, email) VALUES (7, 'old@x.io')")
legacy.execute("""CREATE TABLE email_codes (
    id INTEGER PRIMARY KEY AUTOINCREMENT, user_id INTEGER NOT NULL,
    purpose TEXT NOT NULL CHECK (purpose IN ('login', 'setup')), code_hash TEXT NOT NULL,
    created_at INTEGER NOT NULL, expires_at INTEGER NOT NULL,
    attempts INTEGER NOT NULL DEFAULT 0, used INTEGER NOT NULL DEFAULT 0)""")
legacy.execute("INSERT INTO email_codes (user_id, purpose, code_hash, created_at, expires_at)"
               " VALUES (7, 'login', 'kept-code', 1, 2)")
legacy.commit()
legacy.close()
legacy_app = helpers.create_app({"DATABASE": legacy_path, "TESTING": True})
with legacy_app.app_context():
    helpers.dbmod.migrate_auth_schema()
columns = {row["name"] for row in raw(legacy_path, "PRAGMA table_info(sessions)")}
check("legacy session schema gets required metadata columns",
      {"revoked_reason", "ip", "travel_alerted"}.issubset(columns))
check("session schema migration preserves existing rows",
      raw(legacy_path, "SELECT token_hash FROM sessions")[0]["token_hash"] == "preserved-session")
check("legacy schema gets the recovery-code table",
      bool(raw(legacy_path, "SELECT 1 FROM sqlite_master WHERE type='table' AND name='recovery_codes'")))
check("email-code rebuild keeps existing codes",
      [r["code_hash"] for r in raw(legacy_path, "SELECT code_hash FROM email_codes")] == ["kept-code"])
try:
    raw(legacy_path, "INSERT INTO email_codes (user_id, purpose, code_hash, created_at, expires_at)"
                     " VALUES (7, 'reset', 'h', 1, 2)")
    reset_ok = True
except sqlite3.IntegrityError:
    reset_ok = False
check("legacy email_codes accepts the 'reset' purpose (forgot password works)", reset_ok)
with legacy_app.app_context():
    helpers.dbmod.migrate_auth_schema()  # second run must be a no-op
check("migration is safe to run again",
      len(raw(legacy_path, "SELECT 1 FROM email_codes")) == 2)


# 1. cookie shape ---------------------------------------------------------------
app, path = make_app()
c = app.test_client()
kw = {"headers": UA_VICTIM, "environ_overrides": NET_HOME}
c.post("/login", data={"email": "user@secureshop.local", "password": "User#12345"}, **kw)
c.get("/mfa/", **kw)
c.post("/mfa/setup/start", data={"method": "email"}, **kw)
r = c.post("/mfa/setup/confirm", data={"code": helpers.last_code(app)}, **kw)
sc = [h for h in r.headers.getlist("Set-Cookie") if h.startswith(COOKIE + "=")][0]
check("auth cookie is HttpOnly", "HttpOnly" in sc)
check("auth cookie is SameSite=Strict", "SameSite=Strict" in sc)
token = c.get_cookie(COOKIE).value
check("token is long and opaque (not a user id)", len(token) >= 40 and not token.isdigit())
rows = raw(path, "SELECT token_hash FROM sessions")
check("DB stores only a hash, never the token", len(rows) == 1 and rows[0]["token_hash"] != token)
check("login works with matching client", get(c, "/orders").status_code == 200)

# 2. stolen cookie, different browser (same network) ------------------------------
app, path = make_app()
victim = login(app)
thief = stolen_copy(app, victim)
check("stolen cookie + different User-Agent is rejected",
      get(thief, "/orders", headers=UA_THIEF).status_code == 302)
check("...and the session is revoked server-side",
      raw(path, "SELECT revoked, revoked_reason FROM sessions")[0]["revoked_reason"] == "fingerprint_mismatch")
check("...so even the victim must log in again (fail closed)",
      get(victim, "/orders").status_code == 302)
check("...and the attempt is in the audit log",
      len(raw(path, "SELECT * FROM security_events WHERE event='session_hijack_suspected'")) == 1)

# 3. stolen cookie, different network (network binding is opt-in) ----------------------
app, path = make_app(SESSION_BIND_IP=True)
victim = login(app)
thief = stolen_copy(app, victim)
check("stolen cookie from another network (same UA) is rejected",
      get(thief, "/orders", net=NET_OTHER).status_code == 302)

# 4. same /24 is tolerated when binding is on; binding is off by default ---------------
app, path = make_app(SESSION_BIND_IP=True)
victim = login(app)
check("same /24 network still works", get(victim, "/orders", net=NET_SAME24).status_code == 200)
app, path = make_app()
victim = login(app)
check("default config: switching network does NOT log you out", get(victim, "/orders", net=NET_OTHER).status_code == 200)
check("default config: User-Agent binding still on", get(victim, "/orders", headers=UA_THIEF).status_code == 302)

# 5. forged / random / tampered cookies ---------------------------------------------
app, path = make_app()
login(app)
for label, value in [("random token", "A" * 43), ("user id as cookie", "2"), ("empty-ish", " ")]:
    t = app.test_client()
    t.set_cookie(COOKIE, value)
    check(f"forged cookie rejected ({label})", get(t, "/orders").status_code == 302)

# 6. logout kills the session on the server ------------------------------------------
app, path = make_app()
victim = login(app)
copy = stolen_copy(app, victim)  # identical client details, i.e. the best case for a thief
check("copy works before logout (same UA + network)", get(copy, "/orders").status_code == 200)
victim.post("/logout", headers=UA_VICTIM, environ_overrides=NET_HOME)
check("replaying the cookie after logout fails", get(copy, "/orders").status_code == 302)

# 7. password change signs out every other session -------------------------------------
app, path = make_app()
a = login(app)
b = login(app)  # second device/session of the same user
check("two live sessions", get(b, "/orders").status_code == 200)
a.post("/account/", data={"action": "password", "current_password": "User#12345",
                          "new_password": "NewPass#9999x"}, headers=UA_VICTIM, environ_overrides=NET_HOME)
check("other session killed by password change", get(b, "/orders").status_code == 302)
check("current session survives", get(a, "/orders").status_code == 200)

# 8. 'sign out other devices' ------------------------------------------------------------
app, path = make_app()
a = login(app)
b = login(app)
a.post("/account/", data={"action": "revoke_others"}, headers=UA_VICTIM, environ_overrides=NET_HOME)
check("revoke_others signs out the other device", get(b, "/orders").status_code == 302)
check("revoke_others keeps this device", get(a, "/orders").status_code == 200)

# 9. idle and absolute timeouts ----------------------------------------------------------
app, path = make_app()
c = login(app)
raw(path, "UPDATE sessions SET last_seen = ?", (int(time.time()) - 31 * 60,))
check("idle session (31 min) is rejected", get(c, "/orders").status_code == 302)
app, path = make_app()
c = login(app)
raw(path, "UPDATE sessions SET expires_at = ?", (int(time.time()) - 1,))
check("session past absolute lifetime is rejected", get(c, "/orders").status_code == 302)

# 10. rotation + grace period --------------------------------------------------------------
app, path = make_app()
c = login(app)
old_token = c.get_cookie(COOKIE).value
raw(path, "UPDATE sessions SET rotated_at = ?", (int(time.time()) - 16 * 60,))
check("request after rotation interval succeeds", get(c, "/orders").status_code == 200)
new_token = c.get_cookie(COOKIE).value
check("token was rotated", new_token != old_token)
parallel = app.test_client()
parallel.set_cookie(COOKIE, old_token)
check("old token still works inside the 30 s grace window", get(parallel, "/orders").status_code == 200)
raw(path, "UPDATE sessions SET rotated_at = ?", (int(time.time()) - 120,))
late = app.test_client()
late.set_cookie(COOKIE, old_token)
check("old token is dead after the grace window", get(late, "/orders").status_code == 302)
check("new token keeps working", get(c, "/orders").status_code == 200)

# 11. admin disabling a user ends their sessions at once -------------------------------------
app, path = make_app()
victim = login(app)
admin = login(app, "admin@secureshop.local", "Admin#12345", headers=UA_THIEF, net=NET_OTHER)
uid = raw(path, "SELECT id FROM users WHERE email='user@secureshop.local'")[0]["id"]
admin.post(f"/admin/users/{uid}", data={"action": "toggle_active"}, headers=UA_THIEF, environ_overrides=NET_OTHER)
check("disabled user's session is dead immediately", get(victim, "/orders").status_code == 302)

# 12. account page lists sessions ----------------------------------------------------------------
app, path = make_app()
a = login(app)
check("account page shows active sessions", b"Active sessions" in get(a, "/account/").data)
check("authenticated pages are no-store", get(a, "/account/").headers.get("Cache-Control") == "no-store")

print(f"\n{ok} passed, {fail} failed")
sys.exit(1 if fail else 0)
