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
        "revoked_reason": "TEXT",
        "ip": "TEXT NOT NULL DEFAULT ''",
        "travel_alerted": "INTEGER NOT NULL DEFAULT 0",
    }
    for name, definition in additions.items():
        if name not in columns:
            db.execute(f"ALTER TABLE sessions ADD COLUMN {name} {definition}")

    db.execute(
        "CREATE TABLE IF NOT EXISTS recovery_codes ("
        "id INTEGER PRIMARY KEY AUTOINCREMENT, "
        "user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE, "
        "code_hash TEXT NOT NULL, "
        "created_at INTEGER NOT NULL, "
        "used_at INTEGER)"
    )
    db.execute("CREATE INDEX IF NOT EXISTS idx_recovery_user ON recovery_codes(user_id)")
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


def init_app(app):
    app.teardown_appcontext(close_db)
    app.cli.add_command(init_db_command)
