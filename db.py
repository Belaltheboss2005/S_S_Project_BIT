"""SQLite helpers and demo seed data."""
import os
import sqlite3

import click
from flask import current_app, g
from identity.password_hash import generate_password_hash


def get_db():
    if "db" not in g:
        g.db = sqlite3.connect(current_app.config["DATABASE"])
        g.db.row_factory = sqlite3.Row
        g.db.execute("PRAGMA foreign_keys = ON")
    return g.db


def close_db(_exc=None):
    db = g.pop("db", None)
    if db is not None:
        db.close()


def init_db(seed_demo=True):
    path = current_app.config["DATABASE"]
    os.makedirs(os.path.dirname(path) or ".", exist_ok=True)
    db = get_db()
    with current_app.open_resource("schema.sql") as f:
        db.executescript(f.read().decode("utf-8"))
    if seed_demo:
        if current_app.config.get("APP_ENV") == "production":
            raise RuntimeError("Refusing to add demo accounts in production.")
        seed(db)
    db.commit()


def _table_sql(db, name):
    row = db.execute(
        "SELECT sql FROM sqlite_master WHERE type = 'table' AND name = ?",
        (name,),
    ).fetchone()
    return row["sql"] if row else None


def _add_missing_columns(db, table_info_sql, additions):
    columns = {row["name"] for row in db.execute(table_info_sql)}
    added = []
    for name, statement in additions.items():
        if name not in columns:
            db.execute(statement)
            added.append(name)
    return added


EMAIL_CODES_TABLE = """
CREATE TABLE email_codes (
    id         INTEGER PRIMARY KEY AUTOINCREMENT,
    user_id    INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    purpose    TEXT NOT NULL CHECK (purpose IN ('login', 'setup', 'reset')),
    code_hash  TEXT NOT NULL,
    created_at INTEGER NOT NULL,
    expires_at INTEGER NOT NULL,
    attempts   INTEGER NOT NULL DEFAULT 0,
    used       INTEGER NOT NULL DEFAULT 0
)"""


def migrate_auth_schema():
    """Safely add current auth and M3 schema to older databases; preserve existing rows."""
    db = get_db()
    tables = {
        row["name"] for row in db.execute(
            "SELECT name FROM sqlite_master WHERE type = 'table'"
        )
    }
    required_core = {"users", "products", "coupons", "orders", "order_items", "newsletter"}
    missing_core = required_core - tables
    if missing_core:
        missing = ", ".join(sorted(missing_core))
        raise RuntimeError(
            "Cannot safely upgrade this database; required base tables are missing: "
            f"{missing}. Restore a backup or use --rb only if you intend to erase its data."
        )

    changes = []
    with db:
        db.execute("BEGIN IMMEDIATE")

        if "sessions" not in tables:
            db.execute(
                "CREATE TABLE sessions ("
                "id INTEGER PRIMARY KEY AUTOINCREMENT, "
                "token_hash TEXT NOT NULL UNIQUE, prev_token_hash TEXT, "
                "user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE, "
                "ua_hash TEXT NOT NULL, net TEXT NOT NULL, created_at INTEGER NOT NULL, "
                "last_seen INTEGER NOT NULL, rotated_at INTEGER NOT NULL, "
                "expires_at INTEGER NOT NULL, revoked INTEGER NOT NULL DEFAULT 0, "
                "revoked_reason TEXT, ip TEXT NOT NULL DEFAULT '', "
                "travel_alerted INTEGER NOT NULL DEFAULT 0)"
            )
            changes.append("sessions table")
        for name in _add_missing_columns(db, "PRAGMA table_info(sessions)", {
            "revoked_reason": "ALTER TABLE sessions ADD COLUMN revoked_reason TEXT",
            "ip": "ALTER TABLE sessions ADD COLUMN ip TEXT NOT NULL DEFAULT ''",
            "travel_alerted": "ALTER TABLE sessions ADD COLUMN travel_alerted INTEGER NOT NULL DEFAULT 0",
        }):
            changes.append(f"sessions.{name}")
        db.execute("CREATE INDEX IF NOT EXISTS idx_sessions_prev ON sessions(prev_token_hash)")
        db.execute("CREATE INDEX IF NOT EXISTS idx_sessions_user ON sessions(user_id)")

        if "auth_challenges" not in tables:
            db.execute(
                "CREATE TABLE auth_challenges ("
                "token_hash TEXT PRIMARY KEY, "
                "user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE, "
                "kind TEXT NOT NULL CHECK (kind IN ('login', 'switch')), "
                "provider TEXT NOT NULL CHECK (provider IN ('local', 'google')), "
                "session_id INTEGER REFERENCES sessions(id) ON DELETE CASCADE, "
                "created_at INTEGER NOT NULL, method TEXT, "
                "email_ok INTEGER NOT NULL DEFAULT 0, "
                "webauthn_challenge TEXT, webauthn_purpose TEXT, "
                "webauthn_created_at INTEGER)"
            )
            changes.append("auth_challenges table")
        for name in _add_missing_columns(db, "PRAGMA table_info(auth_challenges)", {
            "webauthn_challenge": "ALTER TABLE auth_challenges ADD COLUMN webauthn_challenge TEXT",
            "webauthn_purpose": "ALTER TABLE auth_challenges ADD COLUMN webauthn_purpose TEXT",
            "webauthn_created_at": "ALTER TABLE auth_challenges ADD COLUMN webauthn_created_at INTEGER",
        }):
            changes.append(f"auth_challenges.{name}")
        db.execute("CREATE INDEX IF NOT EXISTS idx_auth_challenges_user ON auth_challenges(user_id)")

        if "security_events" not in tables:
            db.execute(
                "CREATE TABLE security_events ("
                "id INTEGER PRIMARY KEY AUTOINCREMENT, ts INTEGER NOT NULL, "
                "event TEXT NOT NULL, user_id INTEGER, "
                "ip TEXT NOT NULL DEFAULT '', detail TEXT NOT NULL DEFAULT '')"
            )
            changes.append("security_events table")
        security_columns = {
            row["name"] for row in db.execute("PRAGMA table_info(security_events)")
        }
        for name, statement in {
            "user_id": "ALTER TABLE security_events ADD COLUMN user_id INTEGER",
            "ip": "ALTER TABLE security_events ADD COLUMN ip TEXT NOT NULL DEFAULT ''",
            "detail": "ALTER TABLE security_events ADD COLUMN detail TEXT NOT NULL DEFAULT ''",
        }.items():
            if name not in security_columns:
                db.execute(statement)
                security_columns.add(name)
                changes.append(f"security_events.{name}")
        if {"event", "ts"}.issubset(security_columns):
            db.execute("CREATE INDEX IF NOT EXISTS idx_events_event_ts ON security_events(event, ts)")
        if {"ip", "event", "ts"}.issubset(security_columns):
            db.execute(
                "CREATE INDEX IF NOT EXISTS idx_events_ip_event_ts "
                "ON security_events(ip, event, ts)"
            )
        if {"user_id", "event", "ts"}.issubset(security_columns):
            db.execute(
                "CREATE INDEX IF NOT EXISTS idx_events_user_event_ts "
                "ON security_events(user_id, event, ts)"
            )

        if "email_codes" not in tables:
            db.execute(EMAIL_CODES_TABLE)
            changes.append("email_codes table")
        else:
            email_columns = {
                row["name"] for row in db.execute("PRAGMA table_info(email_codes)")
            }
            if "attempts" not in email_columns:
                db.execute(
                    "ALTER TABLE email_codes ADD COLUMN attempts INTEGER NOT NULL DEFAULT 0"
                )
                changes.append("email_codes.attempts")
            if "used" not in email_columns:
                db.execute(
                    "ALTER TABLE email_codes ADD COLUMN used INTEGER NOT NULL DEFAULT 0"
                )
                changes.append("email_codes.used")
            old_email_codes_sql = _table_sql(db, "email_codes")
            if "'reset'" not in old_email_codes_sql.lower():
                db.execute("ALTER TABLE email_codes RENAME TO email_codes_old")
                db.execute(EMAIL_CODES_TABLE)
                db.execute(
                    "INSERT INTO email_codes "
                    "(id, user_id, purpose, code_hash, created_at, expires_at, attempts, used) "
                    "SELECT id, user_id, purpose, code_hash, created_at, expires_at, attempts, used "
                    "FROM email_codes_old"
                )
                db.execute("DROP TABLE email_codes_old")
                changes.append("email_codes reset-purpose constraint")
        db.execute("CREATE INDEX IF NOT EXISTS idx_email_codes_user ON email_codes(user_id, purpose)")

        if "passkeys" not in tables:
            db.execute(
                "CREATE TABLE passkeys ("
                "id INTEGER PRIMARY KEY AUTOINCREMENT, "
                "user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE, "
                "credential_id TEXT NOT NULL UNIQUE, public_key BLOB NOT NULL, "
                "sign_count INTEGER NOT NULL DEFAULT 0, created_at INTEGER NOT NULL, "
                "last_used INTEGER)"
            )
            changes.append("passkeys table")
        else:
            passkey_columns = {
                row["name"] for row in db.execute("PRAGMA table_info(passkeys)")
            }
            if "last_used" not in passkey_columns:
                db.execute("ALTER TABLE passkeys ADD COLUMN last_used INTEGER")
                changes.append("passkeys.last_used")
        db.execute("CREATE INDEX IF NOT EXISTS idx_passkeys_user ON passkeys(user_id)")

        if "recovery_codes" not in tables:
            db.execute(
                "CREATE TABLE recovery_codes ("
                "id INTEGER PRIMARY KEY AUTOINCREMENT, "
                "user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE, "
                "code_hash TEXT NOT NULL, created_at INTEGER NOT NULL, used_at INTEGER)"
            )
            changes.append("recovery_codes table")
        db.execute("CREATE INDEX IF NOT EXISTS idx_recovery_user ON recovery_codes(user_id)")

        if "admin_audit_events" not in tables:
            db.execute(
                "CREATE TABLE admin_audit_events ("
                "id INTEGER PRIMARY KEY AUTOINCREMENT, ts INTEGER NOT NULL, "
                "actor_user_id INTEGER NOT NULL, action TEXT NOT NULL, "
                "object_type TEXT NOT NULL, object_id TEXT NOT NULL, "
                "before_json TEXT NOT NULL DEFAULT '', after_json TEXT NOT NULL DEFAULT '', "
                "ip TEXT NOT NULL DEFAULT '', "
                "result TEXT NOT NULL DEFAULT 'success' CHECK (result = 'success'))"
            )
            changes.append("admin_audit_events table")
        db.execute("CREATE INDEX IF NOT EXISTS idx_admin_audit_ts ON admin_audit_events(ts)")
        db.execute(
            "CREATE INDEX IF NOT EXISTS idx_admin_audit_action_ts "
            "ON admin_audit_events(action, ts)"
        )
        db.execute(
            "CREATE TRIGGER IF NOT EXISTS admin_audit_no_update "
            "BEFORE UPDATE ON admin_audit_events "
            "BEGIN SELECT RAISE(ABORT, 'admin audit events are append-only'); END"
        )
        db.execute(
            "CREATE TRIGGER IF NOT EXISTS admin_audit_no_delete "
            "BEFORE DELETE ON admin_audit_events "
            "BEGIN SELECT RAISE(ABORT, 'admin audit events are append-only'); END"
        )

        if "coupon_redemptions" not in tables:
            db.execute(
                "CREATE TABLE coupon_redemptions ("
                "coupon_id INTEGER NOT NULL REFERENCES coupons(id), "
                "user_id INTEGER NOT NULL REFERENCES users(id), "
                "order_id INTEGER NOT NULL UNIQUE REFERENCES orders(id), "
                "redeemed_at INTEGER NOT NULL, PRIMARY KEY (coupon_id, user_id))"
            )
            changes.append("coupon_redemptions table")
        db.execute(
            "CREATE INDEX IF NOT EXISTS idx_coupon_redemptions_user "
            "ON coupon_redemptions(user_id, coupon_id)"
        )
        db.execute(
            "CREATE TRIGGER IF NOT EXISTS coupon_redemptions_no_update "
            "BEFORE UPDATE ON coupon_redemptions "
            "BEGIN SELECT RAISE(ABORT, 'coupon redemptions are append-only'); END"
        )
        db.execute(
            "CREATE TRIGGER IF NOT EXISTS coupon_redemptions_no_delete "
            "BEFORE DELETE ON coupon_redemptions "
            "BEGIN SELECT RAISE(ABORT, 'coupon redemptions are append-only'); END"
        )

        order_columns = {row["name"] for row in db.execute("PRAGMA table_info(orders)")}
        if {"user_id", "coupon_code", "created_at"}.issubset(order_columns):
            changes_before_backfill = db.total_changes
            db.execute(
                "INSERT OR IGNORE INTO coupon_redemptions "
                "(coupon_id, user_id, order_id, redeemed_at) "
                "SELECT c.id, o.user_id, o.id, "
                "COALESCE(CAST(strftime('%s', o.created_at) AS INTEGER), 0) "
                "FROM orders o JOIN coupons c ON c.code = o.coupon_code "
                "WHERE o.coupon_code IS NOT NULL"
            )
            if db.total_changes > changes_before_backfill:
                changes.append("coupon redemption history")

    if changes:
        current_app.logger.info("Applied database schema updates: %s", ", ".join(changes))


def prepare_database(app, reset=False):
    if reset and app.config.get("APP_ENV") == "production":
        raise RuntimeError("Refusing to reset or seed the production database.")
    with app.app_context():
        if reset:
            app.logger.warning("--rb requested: dropping and recreating the database.")
            init_db()
            return

        path = current_app.config["DATABASE"]
        if not os.path.exists(path):
            init_db(seed_demo=app.config.get("APP_ENV") != "production")
            return

        existing_table = get_db().execute(
            "SELECT 1 FROM sqlite_master WHERE type = 'table' "
            "AND name NOT LIKE 'sqlite_%' LIMIT 1"
        ).fetchone()
        if existing_table is None:
            init_db(seed_demo=app.config.get("APP_ENV") != "production")
        else:
            migrate_auth_schema()


def seed(db):
    users = [
        ("admin@secureshop.local", "admin", "Admin#12345", "admin", 100000),
        ("user@secureshop.local", "demo_user", "User#12345", "user", 10000),
    ]
    for email, name, pw, role, credit in users:
        db.execute(
            "INSERT INTO users (email, username, password_hash, role, confirmed, credit_cents)"
            " VALUES (?, ?, ?, ?, 1, ?)",
            (email, name, generate_password_hash(pw), role, credit),
        )

    products = [
        ("Wireless Mouse", "Ergonomic 2.4GHz wireless mouse.", "accessories", 1999, 50),
        ("Mechanical Keyboard", "Tactile switches, USB-C, full size.", "accessories", 5999, 30),
        ("27\" Monitor", "1440p IPS display, 75Hz.", "displays", 21999, 15),
        ("USB-C Hub", "7-in-1 hub with HDMI and card reader.", "accessories", 3499, 40),
        ("Laptop Stand", "Aluminium adjustable stand.", "accessories", 2499, 60),
        ("Webcam 1080p", "Plug-and-play webcam with mic.", "video", 4499, 25),
        ("Noise-Cancelling Headphones", "Over-ear, 30h battery.", "audio", 12999, 20),
        ("Bluetooth Speaker", "Portable, water resistant.", "audio", 5499, 35),
    ]
    db.executemany(
        "INSERT INTO products (name, description, category, price_cents, stock)"
        " VALUES (?, ?, ?, ?, ?)",
        products,
    )
    db.execute("INSERT INTO coupons (code, percent, uses_left) VALUES ('WELCOME10', 10, 1000)")


@click.command("init-db")
def init_db_command():
    """Drop and recreate all tables, then load demo data."""
    from flask import current_app
    if current_app.config.get("APP_ENV") == "production":
        raise click.ClickException("init-db is disabled in production; it deletes data and creates published demo accounts.")
    init_db()
    click.echo("Database reset and reinitialized; all existing data was deleted.")


def init_app(app):
    app.teardown_appcontext(close_db)
    app.cli.add_command(init_db_command)
