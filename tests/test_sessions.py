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


# 0. schema.sql defines current structure; startup upgrades older DBs safely ---------------
schema_app = helpers.make_app()
session_columns = {row["name"] for row in raw(
    schema_app.db_path, "PRAGMA table_info(sessions)")}
check("schema.sql defines all session metadata columns",
      {"revoked_reason", "ip", "travel_alerted"}.issubset(session_columns))
schema_tables = {row["name"] for row in raw(
    schema_app.db_path, "SELECT name FROM sqlite_master WHERE type='table'")}
check("schema.sql defines auth, recovery, admin-audit and coupon-redemption tables",
      {"auth_challenges", "recovery_codes", "admin_audit_events",
       "coupon_redemptions"}.issubset(schema_tables))
challenge_columns = {row["name"] for row in raw(
    schema_app.db_path, "PRAGMA table_info(auth_challenges)")}
check("schema.sql defines complete WebAuthn challenge fields",
      {"webauthn_challenge", "webauthn_purpose", "webauthn_created_at"}
      .issubset(challenge_columns))
check("schema creates append-only admin audit triggers",
      len(raw(schema_app.db_path,
              "SELECT name FROM sqlite_master WHERE type='trigger' AND name LIKE 'admin_audit_no_%'")) == 2)
check("schema creates append-only coupon redemption triggers",
      len(raw(schema_app.db_path,
              "SELECT name FROM sqlite_master WHERE type='trigger' AND name LIKE 'coupon_redemptions_no_%'")) == 2)
check("no separate schema migration command is exposed",
      "migrate-auth" not in schema_app.cli.commands)
helpers.dbmod.prepare_database(schema_app)
check("startup leaves a current database intact",
      raw(schema_app.db_path, "SELECT COUNT(*) AS n FROM users")[0]["n"] == 2
      and raw(schema_app.db_path, "SELECT COUNT(*) AS n FROM products")[0]["n"] == 8)

legacy_path = os.path.join(tempfile.mkdtemp(), "legacy.db")
legacy = sqlite3.connect(legacy_path)
legacy.executescript("""
CREATE TABLE users (id INTEGER PRIMARY KEY);
INSERT INTO users (id) VALUES (1);
CREATE TABLE products (id INTEGER PRIMARY KEY);
CREATE TABLE coupons (id INTEGER PRIMARY KEY, code TEXT UNIQUE);
INSERT INTO coupons (id, code) VALUES (1, 'OLD10');
CREATE TABLE orders (
    id INTEGER PRIMARY KEY, user_id INTEGER, coupon_code TEXT, created_at TEXT
);
INSERT INTO orders (id, user_id, coupon_code, created_at)
VALUES (1, 1, 'OLD10', '2026-01-01 00:00:00');
CREATE TABLE order_items (id INTEGER PRIMARY KEY);
CREATE TABLE newsletter (id INTEGER PRIMARY KEY);
CREATE TABLE sessions (
    id INTEGER PRIMARY KEY, token_hash TEXT NOT NULL UNIQUE, prev_token_hash TEXT,
    user_id INTEGER NOT NULL REFERENCES users(id), ua_hash TEXT NOT NULL,
    net TEXT NOT NULL, created_at INTEGER NOT NULL, last_seen INTEGER NOT NULL,
    rotated_at INTEGER NOT NULL, expires_at INTEGER NOT NULL,
    revoked INTEGER NOT NULL DEFAULT 0
);
INSERT INTO sessions
    (id, token_hash, user_id, ua_hash, net, created_at, last_seen, rotated_at, expires_at)
VALUES (1, 'preserved-session-hash', 1, 'ua', 'net', 1, 1, 1, 9999999999);
CREATE TABLE auth_challenges (
    token_hash TEXT PRIMARY KEY,
    user_id INTEGER NOT NULL REFERENCES users(id),
    kind TEXT NOT NULL, provider TEXT NOT NULL, session_id INTEGER,
    created_at INTEGER NOT NULL, method TEXT, email_ok INTEGER NOT NULL DEFAULT 0
);
INSERT INTO auth_challenges
    (token_hash, user_id, kind, provider, created_at, email_ok)
VALUES ('preserved-challenge-hash', 1, 'login', 'local', 1, 0);
CREATE TABLE email_codes (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    purpose TEXT NOT NULL CHECK (purpose IN ('login', 'setup')),
    code_hash TEXT NOT NULL, created_at INTEGER NOT NULL, expires_at INTEGER NOT NULL,
    attempts INTEGER NOT NULL DEFAULT 0, used INTEGER NOT NULL DEFAULT 0
);
CREATE INDEX idx_email_codes_user ON email_codes(user_id, purpose);
INSERT INTO email_codes (user_id, purpose, code_hash, created_at, expires_at)
VALUES (1, 'setup', 'preserved-code-hash', 1, 9999999999);
""")
legacy.commit()
legacy.close()
legacy_app = helpers.create_app({"DATABASE": legacy_path, "TESTING": True})
helpers.dbmod.prepare_database(legacy_app)
helpers.dbmod.prepare_database(legacy_app)
legacy_columns = {row["name"] for row in raw(legacy_path, "PRAGMA table_info(sessions)")}
legacy_tables = {row["name"] for row in raw(legacy_path,
    "SELECT name FROM sqlite_master WHERE type='table'")}
check("startup adds missing session columns",
      {"revoked_reason", "ip", "travel_alerted"}.issubset(legacy_columns))
check("startup adds missing auth, passkey, recovery, audit, and coupon tables",
      {"auth_challenges", "security_events", "passkeys", "recovery_codes",
       "admin_audit_events", "coupon_redemptions"}.issubset(legacy_tables))
challenge_columns = {row["name"] for row in raw(
    legacy_path, "PRAGMA table_info(auth_challenges)")}
check("startup adds missing WebAuthn challenge columns",
      {"webauthn_challenge", "webauthn_purpose", "webauthn_created_at"}
      .issubset(challenge_columns))
check("challenge rows survive adding WebAuthn columns",
      raw(legacy_path, "SELECT token_hash FROM auth_challenges")[0]["token_hash"]
      == "preserved-challenge-hash")
email_rows = raw(legacy_path, "SELECT code_hash FROM email_codes WHERE purpose='setup'")
check("email-code rebuild preserves existing rows",
      len(email_rows) == 1 and email_rows[0]["code_hash"] == "preserved-code-hash")
email_schema = raw(legacy_path,
    "SELECT sql FROM sqlite_master WHERE type='table' AND name='email_codes'")[0]["sql"]
check("upgraded email-code table accepts password-reset codes",
      "'reset'" in email_schema)
check("session rows survive the automatic upgrade",
      raw(legacy_path, "SELECT token_hash FROM sessions")[0]["token_hash"]
      == "preserved-session-hash")
check("coupon redemptions are backfilled once and not duplicated",
      raw(legacy_path, "SELECT COUNT(*) AS n FROM coupon_redemptions")[0]["n"] == 1)

# init-db is an intentional destructive reset; challenge/session foreign keys must drop in order.
reset_app = helpers.make_app()
with reset_app.app_context():
    helpers.dbmod.init_db()
    helpers.dbmod.init_db()
check("database can be reset repeatedly with server-side challenge tables",
      raw(reset_app.db_path, "SELECT COUNT(*) AS n FROM users")[0]["n"] == 2)
with reset_app.app_context():
    helpers.dbmod.get_db().execute(
        "INSERT INTO newsletter (email, coupon_code) VALUES (?, ?)",
        ("before-reset@example.test", "WELCOME10"),
    )
    helpers.dbmod.get_db().commit()
helpers.dbmod.prepare_database(reset_app, reset=True)
check("--rb reset drops old rows and reseeds demo accounts",
      raw(reset_app.db_path, "SELECT COUNT(*) AS n FROM users")[0]["n"] == 2
      and raw(reset_app.db_path, "SELECT COUNT(*) AS n FROM newsletter")[0]["n"] == 0)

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
