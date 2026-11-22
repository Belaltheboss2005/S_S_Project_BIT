DROP TABLE IF EXISTS recovery_codes;
DROP TABLE IF EXISTS admin_audit_events;
DROP TABLE IF EXISTS coupon_redemptions;
DROP TABLE IF EXISTS passkeys;
DROP TABLE IF EXISTS email_codes;
DROP TABLE IF EXISTS security_events;
DROP TABLE IF EXISTS auth_challenges;
DROP TABLE IF EXISTS sessions;
DROP TABLE IF EXISTS order_items;
DROP TABLE IF EXISTS orders;
DROP TABLE IF EXISTS newsletter;
DROP TABLE IF EXISTS coupons;
DROP TABLE IF EXISTS products;
DROP TABLE IF EXISTS users;

CREATE TABLE users (
    id            INTEGER PRIMARY KEY AUTOINCREMENT,
    email         TEXT NOT NULL UNIQUE,
    username      TEXT NOT NULL,
    password_hash TEXT NOT NULL,
    role          TEXT NOT NULL DEFAULT 'user' CHECK (role IN ('user', 'admin')),
    confirmed     INTEGER NOT NULL DEFAULT 0,
    credit_cents  INTEGER NOT NULL DEFAULT 0 CHECK (credit_cents >= 0),
    full_name     TEXT NOT NULL DEFAULT '',
    address       TEXT NOT NULL DEFAULT '',
    active        INTEGER NOT NULL DEFAULT 1,
    mfa_method    TEXT CHECK (mfa_method IN ('email', 'passkey')),  -- NULL = not set up yet
    auth_provider TEXT NOT NULL DEFAULT 'local' CHECK (auth_provider IN ('local', 'google')),
    google_sub    TEXT UNIQUE,
    created_at    TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
);

CREATE TABLE products (
    id          INTEGER PRIMARY KEY AUTOINCREMENT,
    name        TEXT NOT NULL,
    description TEXT NOT NULL DEFAULT '',
    category    TEXT NOT NULL DEFAULT 'general',
    price_cents INTEGER NOT NULL CHECK (price_cents >= 0),
    stock       INTEGER NOT NULL DEFAULT 0 CHECK (stock >= 0),
    active      INTEGER NOT NULL DEFAULT 1
);

CREATE TABLE coupons (
    id         INTEGER PRIMARY KEY AUTOINCREMENT,
    code       TEXT NOT NULL UNIQUE,
    percent    INTEGER NOT NULL CHECK (percent BETWEEN 1 AND 90),
    uses_left  INTEGER NOT NULL DEFAULT 1 CHECK (uses_left >= 0),
    active     INTEGER NOT NULL DEFAULT 1
);

CREATE TABLE newsletter (
    id          INTEGER PRIMARY KEY AUTOINCREMENT,
    email       TEXT NOT NULL UNIQUE,
    coupon_code TEXT NOT NULL,
    created_at  TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
);

CREATE TABLE orders (
    id           INTEGER PRIMARY KEY AUTOINCREMENT,
    user_id      INTEGER NOT NULL REFERENCES users(id),
    subtotal_cents INTEGER NOT NULL,
    discount_cents INTEGER NOT NULL DEFAULT 0,
    total_cents  INTEGER NOT NULL,
    coupon_code  TEXT,
    created_at   TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
);

CREATE TABLE coupon_redemptions (
    coupon_id   INTEGER NOT NULL REFERENCES coupons(id),
    user_id     INTEGER NOT NULL REFERENCES users(id),
    order_id    INTEGER NOT NULL UNIQUE REFERENCES orders(id),
    redeemed_at INTEGER NOT NULL,
    PRIMARY KEY (coupon_id, user_id)
);
CREATE INDEX idx_coupon_redemptions_user ON coupon_redemptions(user_id, coupon_id);
CREATE TRIGGER coupon_redemptions_no_update
BEFORE UPDATE ON coupon_redemptions
BEGIN
    SELECT RAISE(ABORT, 'coupon redemptions are append-only');
END;
CREATE TRIGGER coupon_redemptions_no_delete
BEFORE DELETE ON coupon_redemptions
BEGIN
    SELECT RAISE(ABORT, 'coupon redemptions are append-only');
END;

CREATE TABLE order_items (
    id          INTEGER PRIMARY KEY AUTOINCREMENT,
    order_id    INTEGER NOT NULL REFERENCES orders(id),
    product_id  INTEGER NOT NULL REFERENCES products(id),
    name        TEXT NOT NULL,
    price_cents INTEGER NOT NULL,
    quantity    INTEGER NOT NULL CHECK (quantity > 0)
);

-- Server-side login sessions: the browser holds only a random token; we store its hash.
CREATE TABLE sessions (
    id              INTEGER PRIMARY KEY AUTOINCREMENT,
    token_hash      TEXT NOT NULL UNIQUE,
    prev_token_hash TEXT,
    user_id         INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    ua_hash         TEXT NOT NULL,
    net             TEXT NOT NULL,
    created_at      INTEGER NOT NULL,
    last_seen       INTEGER NOT NULL,
    rotated_at      INTEGER NOT NULL,
    expires_at      INTEGER NOT NULL,
    revoked         INTEGER NOT NULL DEFAULT 0,
    revoked_reason  TEXT,
    ip              TEXT NOT NULL DEFAULT '',   -- last client IP seen (impossible-travel check)
    travel_alerted  INTEGER NOT NULL DEFAULT 0  -- user already emailed about this session
);
CREATE INDEX idx_sessions_prev ON sessions(prev_token_hash);
CREATE INDEX idx_sessions_user ON sessions(user_id);

-- MFA workflow state lives in the database; the browser receives only an opaque token.
CREATE TABLE auth_challenges (
    token_hash  TEXT PRIMARY KEY,
    user_id     INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    kind        TEXT NOT NULL CHECK (kind IN ('login', 'switch')),
    provider    TEXT NOT NULL CHECK (provider IN ('local', 'google')),
    session_id  INTEGER REFERENCES sessions(id) ON DELETE CASCADE,
    created_at  INTEGER NOT NULL,
    method      TEXT,
    email_ok    INTEGER NOT NULL DEFAULT 0,
    webauthn_challenge TEXT,
    webauthn_purpose   TEXT,
    webauthn_created_at INTEGER
);
CREATE INDEX idx_auth_challenges_user ON auth_challenges(user_id);

-- Append-only audit trail of security-relevant events.
CREATE TABLE security_events (
    id      INTEGER PRIMARY KEY AUTOINCREMENT,
    ts      INTEGER NOT NULL,
    event   TEXT NOT NULL,
    user_id INTEGER,
    ip      TEXT NOT NULL DEFAULT '',
    detail  TEXT NOT NULL DEFAULT ''
);
CREATE INDEX idx_events_event_ts ON security_events(event, ts);
CREATE INDEX idx_events_ip_event_ts ON security_events(ip, event, ts);
CREATE INDEX idx_events_user_event_ts ON security_events(user_id, event, ts);

-- Append-only record of successful administrative mutations.
CREATE TABLE admin_audit_events (
    id             INTEGER PRIMARY KEY AUTOINCREMENT,
    ts             INTEGER NOT NULL,
    actor_user_id  INTEGER NOT NULL,
    action         TEXT NOT NULL,
    object_type    TEXT NOT NULL,
    object_id      TEXT NOT NULL,
    before_json    TEXT NOT NULL DEFAULT '',
    after_json     TEXT NOT NULL DEFAULT '',
    ip             TEXT NOT NULL DEFAULT '',
    result         TEXT NOT NULL DEFAULT 'success' CHECK (result = 'success')
);
CREATE INDEX idx_admin_audit_ts ON admin_audit_events(ts);
CREATE INDEX idx_admin_audit_action_ts ON admin_audit_events(action, ts);
CREATE TRIGGER admin_audit_no_update
BEFORE UPDATE ON admin_audit_events
BEGIN
    SELECT RAISE(ABORT, 'admin audit events are append-only');
END;
CREATE TRIGGER admin_audit_no_delete
BEFORE DELETE ON admin_audit_events
BEGIN
    SELECT RAISE(ABORT, 'admin audit events are append-only');
END;

-- One-time codes emailed as a second factor. Only an HMAC of the code is stored.
CREATE TABLE email_codes (
    id         INTEGER PRIMARY KEY AUTOINCREMENT,
    user_id    INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    purpose    TEXT NOT NULL CHECK (purpose IN ('login', 'setup', 'reset')),
    code_hash  TEXT NOT NULL,
    created_at INTEGER NOT NULL,
    expires_at INTEGER NOT NULL,
    attempts   INTEGER NOT NULL DEFAULT 0,
    used       INTEGER NOT NULL DEFAULT 0
);
CREATE INDEX idx_email_codes_user ON email_codes(user_id, purpose);

-- WebAuthn credentials (public key only; the private key never leaves the user's device).
CREATE TABLE passkeys (
    id            INTEGER PRIMARY KEY AUTOINCREMENT,
    user_id       INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    credential_id TEXT NOT NULL UNIQUE,   -- base64url
    public_key    BLOB NOT NULL,
    sign_count    INTEGER NOT NULL DEFAULT 0,
    created_at    INTEGER NOT NULL,
    last_used     INTEGER
);
CREATE INDEX idx_passkeys_user ON passkeys(user_id);

-- Backup second factor. Shown to the user once; only a salted scrypt hash is stored.
CREATE TABLE recovery_codes (
    id         INTEGER PRIMARY KEY AUTOINCREMENT,
    user_id    INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    code_hash  TEXT NOT NULL,
    created_at INTEGER NOT NULL,
    used_at    INTEGER
);
CREATE INDEX idx_recovery_user ON recovery_codes(user_id);
