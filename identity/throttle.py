"""Rate limiting and temporary lockout for the password step and registration. Owner: Member 1.

Counts come from the append-only `security_events` table, so the limits survive restarts and
need no extra storage. Two independent limits on the password login:

  * per email address  - stops online guessing against one account (brute force);
  * per client IP      - stops one machine spraying many accounts (credential stuffing,
                         password spraying), which a per-account limit alone never notices.

The per-address counter is keyed on the *submitted email string*, not on the user id, so an
address that has no account locks exactly like one that does: the lockout message cannot be used
to discover which emails are registered. The lock is temporary (it ages out of the window), so an
attacker can at worst delay the real user for LOGIN_FAIL_WINDOW, never lock them out for good,
and the real user still has Google sign-in or can wait it out.
"""
import time

from flask import current_app, request

from db import get_db


def _since():
    return int(time.time()) - current_app.config["LOGIN_FAIL_WINDOW"]


def email_key(email):
    return "email:" + email[:100]


def login_blocked(email):
    """Why the password step must be refused right now ('account' or 'ip'), or None."""
    cfg = current_app.config
    db = get_db()
    last_ok = db.execute(
        "SELECT COALESCE(MAX(id), 0) AS id FROM security_events"
        " WHERE event = 'login_password_ok' AND detail = ?",
        (email_key(email),),
    ).fetchone()["id"]
    per_email = db.execute(
        "SELECT COUNT(*) AS c FROM security_events"
        " WHERE ts >= ? AND id > ? AND event = 'login_failed' AND detail = ?",
        (_since(), last_ok, email_key(email)),
    ).fetchone()["c"]
    if per_email >= cfg["LOGIN_MAX_FAILS"]:
        return "account"
    per_ip = db.execute(
        "SELECT COUNT(*) AS c FROM security_events WHERE ts >= ? AND event = 'login_failed' AND ip = ?",
        (_since(), request.remote_addr or "")).fetchone()["c"]
    if per_ip >= cfg["LOGIN_IP_MAX_FAILS"]:
        return "ip"
    return None


def register_blocked():
    n = get_db().execute(
        "SELECT COUNT(*) AS c FROM security_events WHERE ts >= ?"
        " AND event IN ('register', 'register_existing_email') AND ip = ?",
        (_since(), request.remote_addr or "")).fetchone()["c"]
    return n >= current_app.config["REGISTER_IP_MAX"]


def checkout_block_reason(user_id):
    """Atomically record a checkout attempt or flag an account/IP burst."""
    cfg = current_app.config
    now = int(time.time())
    ip = request.remote_addr or ""
    db = get_db()
    db.execute("BEGIN IMMEDIATE")
    try:
        user_attempts = db.execute(
            "SELECT COUNT(*) AS c FROM security_events"
            " WHERE event = 'checkout_attempt' AND user_id = ? AND ts >= ?",
            (user_id, now - cfg["CHECKOUT_USER_WINDOW"]),
        ).fetchone()["c"]
        ip_attempts = db.execute(
            "SELECT COUNT(*) AS c FROM security_events"
            " WHERE event = 'checkout_attempt' AND ip = ? AND ts >= ?",
            (ip, now - cfg["CHECKOUT_IP_WINDOW"]),
        ).fetchone()["c"]

        reason = None
        if user_attempts >= cfg["CHECKOUT_USER_MAX_REQUESTS"]:
            reason = "account_burst"
        elif ip_attempts >= cfg["CHECKOUT_IP_MAX_REQUESTS"]:
            reason = "ip_rate"

        from identity import sessions

        if reason is None:
            sessions.log_event("checkout_attempt", user_id)
            return None

        already_alerted = db.execute(
            "SELECT 1 FROM security_events WHERE event = 'checkout_burst_suspected'"
            " AND ip = ? AND ts >= ? LIMIT 1",
            (ip, now - cfg["CHECKOUT_IP_WINDOW"]),
        ).fetchone()
        if already_alerted is None:
            sessions.log_event("checkout_burst_suspected", user_id, reason)
        else:
            db.commit()
        return reason
    except Exception:
        db.rollback()
        raise
