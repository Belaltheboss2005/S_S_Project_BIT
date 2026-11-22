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


def init_db():
    path = current_app.config["DATABASE"]
    os.makedirs(os.path.dirname(path) or ".", exist_ok=True)
    db = get_db()
    with current_app.open_resource("schema.sql") as f:
        db.executescript(f.read().decode("utf-8"))
    seed(db)
    db.commit()


def migrate_auth_schema():
    """Apply additive session and recovery-code changes to existing databases."""
    db = get_db()
    table = db.execute(
        "SELECT 1 FROM sqlite_master WHERE type = 'table' AND name = 'sessions'"
    ).fetchone()
    if table is None:
        raise RuntimeError("The sessions table is missing; initialize the database first.")

    columns = {row["name"] for row in db.execute("PRAGMA table_info(sessions)")}
    additions = {
        "revoked_reason": "ALTER TABLE sessions ADD COLUMN revoked_reason TEXT",
        "ip": "ALTER TABLE sessions ADD COLUMN ip TEXT NOT NULL DEFAULT ''",
        "travel_alerted": "ALTER TABLE sessions ADD COLUMN travel_alerted INTEGER NOT NULL DEFAULT 0",
    }
    for name, statement in additions.items():
        if name not in columns:
            db.execute(statement)

    db.execute(
        "CREATE TABLE IF NOT EXISTS auth_challenges ("
        "token_hash TEXT PRIMARY KEY, "
        "user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE, "
        "kind TEXT NOT NULL CHECK (kind IN ('login', 'switch')), "
        "provider TEXT NOT NULL CHECK (provider IN ('local', 'google')), "
        "session_id INTEGER REFERENCES sessions(id) ON DELETE CASCADE, "
        "created_at INTEGER NOT NULL, "
        "method TEXT, "
        "email_ok INTEGER NOT NULL DEFAULT 0, "
        "webauthn_challenge TEXT, "
        "webauthn_purpose TEXT, "
        "webauthn_created_at INTEGER)"
    )
    challenge_columns = {
        row["name"] for row in db.execute("PRAGMA table_info(auth_challenges)")
    }
    challenge_additions = {
        "webauthn_challenge": "ALTER TABLE auth_challenges ADD COLUMN webauthn_challenge TEXT",
        "webauthn_purpose": "ALTER TABLE auth_challenges ADD COLUMN webauthn_purpose TEXT",
        "webauthn_created_at": "ALTER TABLE auth_challenges ADD COLUMN webauthn_created_at INTEGER",
    }
    for name, statement in challenge_additions.items():
        if name not in challenge_columns:
            db.execute(statement)
    db.execute("CREATE INDEX IF NOT EXISTS idx_auth_challenges_user ON auth_challenges(user_id)")
    security_event_columns = {
        row["name"] for row in db.execute("PRAGMA table_info(security_events)")
    }
    if {"ip", "event", "ts"}.issubset(security_event_columns):
        db.execute(
            "CREATE INDEX IF NOT EXISTS idx_events_ip_event_ts "
            "ON security_events(ip, event, ts)"
        )
    if {"user_id", "event", "ts"}.issubset(security_event_columns):
        db.execute(
            "CREATE INDEX IF NOT EXISTS idx_events_user_event_ts "
            "ON security_events(user_id, event, ts)"
        )
    db.execute(
        "CREATE TABLE IF NOT EXISTS recovery_codes ("
        "id INTEGER PRIMARY KEY AUTOINCREMENT, "
        "user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE, "
        "code_hash TEXT NOT NULL, "
        "created_at INTEGER NOT NULL, "
        "used_at INTEGER)"
    )
    db.execute("CREATE INDEX IF NOT EXISTS idx_recovery_user ON recovery_codes(user_id)")
    db.execute(
        "CREATE TABLE IF NOT EXISTS admin_audit_events ("
        "id INTEGER PRIMARY KEY AUTOINCREMENT, "
        "ts INTEGER NOT NULL, "
        "actor_user_id INTEGER NOT NULL, "
        "action TEXT NOT NULL, "
        "object_type TEXT NOT NULL, "
        "object_id TEXT NOT NULL, "
        "before_json TEXT NOT NULL DEFAULT '', "
        "after_json TEXT NOT NULL DEFAULT '', "
        "ip TEXT NOT NULL DEFAULT '', "
        "result TEXT NOT NULL DEFAULT 'success' CHECK (result = 'success'))"
    )
    db.execute("CREATE INDEX IF NOT EXISTS idx_admin_audit_ts ON admin_audit_events(ts)")
    db.execute(
        "CREATE INDEX IF NOT EXISTS idx_admin_audit_action_ts ON admin_audit_events(action, ts)"
    )
    db.execute(
        "CREATE TRIGGER IF NOT EXISTS admin_audit_no_update BEFORE UPDATE ON admin_audit_events "
        "BEGIN SELECT RAISE(ABORT, 'admin audit events are append-only'); END"
    )
    db.execute(
        "CREATE TRIGGER IF NOT EXISTS admin_audit_no_delete BEFORE DELETE ON admin_audit_events "
        "BEGIN SELECT RAISE(ABORT, 'admin audit events are append-only'); END"
    )
    db.execute(
        "CREATE TABLE IF NOT EXISTS coupon_redemptions ("
        "coupon_id INTEGER NOT NULL REFERENCES coupons(id), "
        "user_id INTEGER NOT NULL REFERENCES users(id), "
        "order_id INTEGER NOT NULL UNIQUE REFERENCES orders(id), "
        "redeemed_at INTEGER NOT NULL, "
        "PRIMARY KEY (coupon_id, user_id))"
    )
    db.execute(
        "CREATE INDEX IF NOT EXISTS idx_coupon_redemptions_user"
        " ON coupon_redemptions(user_id, coupon_id)"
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
    existing_tables = {
        row["name"] for row in db.execute(
            "SELECT name FROM sqlite_master WHERE type = 'table'"
        )
    }
    if {"orders", "coupons"}.issubset(existing_tables):
        db.execute(
            "INSERT OR IGNORE INTO coupon_redemptions "
            "(coupon_id, user_id, order_id, redeemed_at) "
            "SELECT c.id, o.user_id, o.id,"
            " COALESCE(CAST(strftime('%s', o.created_at) AS INTEGER), 0)"
            " FROM orders o JOIN coupons c ON c.code = o.coupon_code"
            " WHERE o.coupon_code IS NOT NULL"
        )
    db.commit()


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
    """Create tables and load demo data."""
    init_db()
    click.echo("Database initialised with demo data.")


@click.command("migrate-auth")
def migrate_auth_schema_command():
    """Apply additive authentication and admin-audit schema changes."""
    migrate_auth_schema()
    click.echo("Authentication and admin-audit schema migrated.")


def init_app(app):
    app.teardown_appcontext(close_db)
    app.cli.add_command(init_db_command)
    app.cli.add_command(migrate_auth_schema_command)
