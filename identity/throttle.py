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
    # Only failures AFTER the last correct password count: a user who mistypes, then gets it
    # right, starts again from zero instead of carrying old typos towards a lockout. Ordered by
    # row id, not timestamp, so events in the same second are still ordered correctly.
    last_ok = db.execute(
        "SELECT COALESCE(MAX(id), 0) AS i FROM security_events WHERE event = 'login_password_ok' AND detail = ?",
        (email_key(email),)).fetchone()["i"]
    per_email = db.execute(
        "SELECT COUNT(*) AS c FROM security_events"
        " WHERE ts >= ? AND id > ? AND event = 'login_failed' AND detail = ?",
        (_since(), last_ok, email_key(email))).fetchone()["c"]
    if per_email >= cfg["LOGIN_MAX_FAILS"]:
        return "account"
    # The per-IP counter deliberately does NOT reset on success: a sprayer who owns one valid
    # account must not be able to clear its own record by logging in to it.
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
