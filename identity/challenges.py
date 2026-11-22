"""Short-lived MFA workflow state stored server-side and referenced by an opaque cookie token."""
import hashlib
import secrets
import time

from flask import current_app, session

from db import get_db

SESSION_KEYS = {
    "login": "pending_challenge",
    "switch": "mfa_switch_challenge",
}
LEGACY_KEYS = ("pending", "mfa_switch")


def _token_hash(token):
    return hashlib.sha256(token.encode("utf-8")).hexdigest()


def create(user_id, kind, provider="local", session_id=None):
    if kind not in SESSION_KEYS or provider not in ("local", "google"):
        raise ValueError("Invalid authentication challenge")
    delete(kind)
    token = secrets.token_urlsafe(32)
    now = int(time.time())
    db = get_db()
    db.execute("DELETE FROM auth_challenges WHERE created_at < ?",
               (now - current_app.config["MFA_PENDING_TTL"],))
    db.execute(
        "INSERT INTO auth_challenges "
        "(token_hash, user_id, kind, provider, session_id, created_at)"
        " VALUES (?, ?, ?, ?, ?, ?)",
        (_token_hash(token), user_id, kind, provider, session_id, now),
    )
    db.commit()
    session.pop(LEGACY_KEYS[0], None)
    session.pop(LEGACY_KEYS[1], None)
    session[SESSION_KEYS[kind]] = token
    return token


def current(kind):
    if kind not in SESSION_KEYS:
        raise ValueError("Invalid authentication challenge")
    token = session.get(SESSION_KEYS[kind])
    if not isinstance(token, str) or not token or len(token) > 128:
        return None
    db = get_db()
    row = db.execute(
        "SELECT * FROM auth_challenges WHERE token_hash = ? AND kind = ?",
        (_token_hash(token), kind),
    ).fetchone()
    if row is None:
        session.pop(SESSION_KEYS[kind], None)
        return None
    if int(time.time()) - row["created_at"] > current_app.config["MFA_PENDING_TTL"]:
        db.execute("DELETE FROM auth_challenges WHERE token_hash = ?", (row["token_hash"],))
        db.commit()
        session.pop(SESSION_KEYS[kind], None)
        return None
    return row


def update(kind, **changes):
    row = current(kind)
    if row is None:
        return False
    if set(changes) - {"method", "email_ok"}:
        raise ValueError("Unsupported authentication challenge field")
    method = changes.get("method", row["method"])
    email_ok = int(changes.get("email_ok", row["email_ok"]))
    get_db().execute(
        "UPDATE auth_challenges SET method = ?, email_ok = ? WHERE token_hash = ?",
        (method, email_ok, row["token_hash"]),
    )
    get_db().commit()
    return True


def store_webauthn(kind, challenge, purpose):
    row = current(kind)
    if row is None:
        return False
    now = int(time.time())
    get_db().execute(
        "UPDATE auth_challenges SET webauthn_challenge = ?, webauthn_purpose = ?,"
        " webauthn_created_at = ? WHERE token_hash = ?",
        (challenge, purpose, now, row["token_hash"]),
    )
    get_db().commit()
    return True


def take_webauthn(kind, purpose, ttl):
    row = current(kind)
    if row is None:
        return None
    db = get_db()
    db.execute("BEGIN IMMEDIATE")
    row = db.execute(
        "SELECT * FROM auth_challenges WHERE token_hash = ? AND kind = ?",
        (row["token_hash"], kind),
    ).fetchone()
    if row is None:
        db.commit()
        return None
    challenge = row["webauthn_challenge"]
    stored_purpose = row["webauthn_purpose"]
    created_at = row["webauthn_created_at"]
    db.execute(
        "UPDATE auth_challenges SET webauthn_challenge = NULL, webauthn_purpose = NULL,"
        " webauthn_created_at = NULL WHERE token_hash = ?",
        (row["token_hash"],),
    )
    db.commit()
    if (stored_purpose != purpose or not created_at
            or int(time.time()) - created_at > ttl):
        return None
    return challenge


def delete(kind):
    if kind not in SESSION_KEYS:
        raise ValueError("Invalid authentication challenge")
    token = session.pop(SESSION_KEYS[kind], None)
    session.pop(LEGACY_KEYS[0], None)
    session.pop(LEGACY_KEYS[1], None)
    if isinstance(token, str) and token and len(token) <= 128:
        db = get_db()
        db.execute("DELETE FROM auth_challenges WHERE token_hash = ?", (_token_hash(token),))
        db.commit()


def clear():
    delete("login")
    delete("switch")
