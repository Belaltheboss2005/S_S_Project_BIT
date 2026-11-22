"""Registration, email confirmation, login/logout. Owner: Member 1."""
import functools
import re
import sqlite3
import time

from flask import (Blueprint, abort, current_app, flash, g, redirect,
                   render_template, request, session, url_for)
from identity.password_hash import check_password_hash, generate_password_hash
from identity import csrf, passwords, sessions, throttle
from db import get_db

bp = Blueprint("auth", __name__)

EMAIL_RE = re.compile(r"^[^@\s]+@[^@\s]+\.[^@\s]+$")

# Checked against when the email is unknown, so "no such user" takes as long as "wrong password"
# and response timing cannot be used to enumerate accounts.
_DUMMY_HASH = generate_password_hash("timing-equaliser-not-a-real-password")

REGISTER_MESSAGE = ("Account created. Last step: choose how you will verify it's you. "
                    "We email you a code to confirm your address.")


def password_stamp(password_hash):
    """Short fingerprint of the stored password hash, kept in the pending-login state.

    If the password changes (or is reset) while someone is half-way through logging in, the
    stamp no longer matches and that half-finished login is void: whoever typed the OLD password
    cannot finish with a second factor afterwards. A hash of the hash, so the signed-but-readable
    session cookie never carries any part of the real password hash.
    """
    import hashlib
    return hashlib.sha256(password_hash.encode("utf-8")).hexdigest()[:16]


def start_pending(user):
    """Password step passed: park the browser in the pending-MFA state for this user."""
    session.pop("mfa_switch", None)
    session.pop("decoy", None)
    session["pending"] = {"uid": user["id"], "ts": int(time.time()),
                          "pw": password_stamp(user["password_hash"])}


def finish_login(user, method):
    """The single place where a fully authenticated session is created.

    `method` records how the user proved who they are: 'password+email', 'password+passkey' or
    'google'. Every login path (password+MFA, Google) must end here.
    """
    if g.auth_session is not None:  # logging in again: retire the old session
        sessions.revoke(g.auth_session["id"], "relogin")
    session.pop("pending", None)
    session.pop("mfa_switch", None)
    session.pop("decoy", None)
    csrf.rotate()  # a token seen before login must not work after it
    g.new_auth_token = sessions.create(user["id"])
    sessions.log_event("login_success", user["id"], method)
    flash(f"Welcome back, {user['username']}!", "success")


@bp.before_app_request
def load_user():
    g.user = None
    g.auth_session = None
    row = sessions.load()
    if row is not None:
        user = get_db().execute(
            "SELECT * FROM users WHERE id = ? AND active = 1", (row["user_id"],)
        ).fetchone()
        if user is None:
            sessions.revoke(row["id"], "user_disabled")
            g.clear_auth_cookie = True
        else:
            g.user = user
            g.auth_session = row
    elif getattr(g, "session_ended", None) == "fingerprint_mismatch":
        flash("You were signed out because your session was used from a different "
              "device or network. Please log in again.", "error")
    elif getattr(g, "session_ended", None) == "impossible_travel":
        flash("You were signed out because your session suddenly moved to a very different "
              "network. Please log in again.", "error")
    elif getattr(g, "session_ended", None) in ("idle_timeout", "expired"):
        flash("Your session expired. Please log in again.", "info")


@bp.after_app_request
def apply_auth_cookie(resp):
    if getattr(g, "new_auth_token", None):
        sessions.set_cookie(resp, g.new_auth_token)
    elif getattr(g, "clear_auth_cookie", False):
        sessions.clear_cookie(resp)
    if getattr(g, "user", None) is not None:
        resp.headers["Cache-Control"] = "no-store"  # don't leave account pages in caches
    return resp


def login_required(view):
    @functools.wraps(view)
    def wrapped(**kwargs):
        if g.user is None:
            flash("Please log in first.", "error")
            return redirect(url_for("auth.login"))
        return view(**kwargs)
    return wrapped


def admin_required(view):
    @functools.wraps(view)
    def wrapped(**kwargs):
        if g.user is None:
            flash("Please log in first.", "error")
            return redirect(url_for("auth.login"))
        if g.user["role"] != "admin":
            abort(403)
        return view(**kwargs)
    return wrapped


@bp.route("/register", methods=["GET", "POST"])
def register():
    """Create the account, then go STRAIGHT to two-step setup.

    There is no separate "click the link in your email" step: the one-time code emailed during
    setup (see mfa.py) is what proves the address, and finishing setup marks the account confirmed.
    Until then the account cannot get a session.
    """
    if request.method == "POST":
        email = request.form.get("email", "").strip().lower()
        username = request.form.get("username", "").strip()
        password = request.form.get("password", "")
        error = None

        if throttle.register_blocked():
            sessions.log_event("register_throttled", None, email[:100])
            flash("Too many sign-ups from your network. Please try again later.", "error")
            return render_template("register.html"), 429
        if not EMAIL_RE.match(email) or len(email) > 254:
            error = "Please enter a valid email address."
        elif not (3 <= len(username) <= 30):
            error = "Username must be 3-30 characters."
        else:
            error = passwords.problem(password, email=email, username=username)

        if error is None:
            db = get_db()
            hashed = generate_password_hash(password)
            existing = db.execute("SELECT * FROM users WHERE email = ?", (email,)).fetchone()
            user_id = None
            try:
                if existing is None:
                    cur = db.execute(
                        "INSERT INTO users (email, username, password_hash, credit_cents) VALUES (?, ?, ?, ?)",
                        (email, username, hashed, current_app.config["STARTING_CREDIT_CENTS"]))
                    user_id = cur.lastrowid
                elif not existing["confirmed"] and existing["active"] and not existing["google_sub"]:
                    # Anti-squatting: this address was never proven by anyone, so whoever registers
                    # it now gets to try. The earlier password, passkeys, codes and sessions are wiped,
                    # so a squatter learns nothing and the real owner is not locked out.
                    db.execute("UPDATE users SET username = ?, password_hash = ?, mfa_method = NULL WHERE id = ?",
                               (username, hashed, existing["id"]))
                    db.execute("DELETE FROM passkeys WHERE user_id = ?", (existing["id"],))
                    db.execute("DELETE FROM email_codes WHERE user_id = ?", (existing["id"],))
                    user_id = existing["id"]
                db.commit()
            except sqlite3.IntegrityError:
                db.rollback()
                user_id = None
                existing = db.execute("SELECT * FROM users WHERE email = ?", (email,)).fetchone()
            if user_id is None:
                # The address belongs to a confirmed account. Saying "already registered" would let
                # anyone test which emails have accounts (enumeration). Instead the visitor gets the
                # exact same next page as a new sign-up; the codes it asks for can never succeed, and
                # the real owner is emailed a notice instead of a code (see mfa.py "decoy").
                sessions.log_event("register_existing_email", existing["id"] if existing else None)
                session.pop("pending", None)
                session.pop("mfa_switch", None)
                # `email` is what the visitor typed: the decoy pages show it masked exactly like a
                # real sign-up would, even when the existing account is disabled.
                session["decoy"] = {"uid": existing["id"] if existing else None, "ts": int(time.time()),
                                    "email": email}
                flash(REGISTER_MESSAGE, "info")
                return redirect(url_for("mfa.gate"))
            else:
                if existing is not None:
                    sessions.revoke_all_for_user(user_id, reason="re-registered_unconfirmed")
                sessions.log_event("register", user_id)
                start_pending({"id": user_id, "password_hash": hashed})
                flash(REGISTER_MESSAGE, "info")
                return redirect(url_for("mfa.gate"))
        flash(error, "error")
    return render_template("register.html")


@bp.route("/login", methods=["GET", "POST"])
def login():
    if request.method == "POST":
        email = request.form.get("email", "").strip().lower()
        password = request.form.get("password", "")
        # Over-long input is a failed attempt, never silently cut down: truncating would let
        # "<the real 128-char password>WRONG" log in. No stored email or password exceeds the limits.
        too_long = len(email) > 254 or len(password) > current_app.config["PASSWORD_MAX_LENGTH"]
        email = email[:254]
        blocked = throttle.login_blocked(email)
        if blocked:
            # Checked BEFORE the password, so a locked address gives no oracle at all. Same message
            # whether or not the account exists.
            sessions.log_event("login_throttled", None, f"{blocked} {throttle.email_key(email)}"[:200])
            flash("Too many failed sign-in attempts. Please wait 15 minutes and try again.", "error")
            return render_template("login.html"), 429
        user = get_db().execute(
            "SELECT * FROM users WHERE email = ?", (email,)
        ).fetchone()

        # The hash still runs on over-long input (on a bounded slice) so timing stays uniform.
        password_ok = check_password_hash(user["password_hash"] if user else _DUMMY_HASH,
                                          password[:current_app.config["PASSWORD_MAX_LENGTH"]]) and not too_long
        if user is None or not password_ok:
            sessions.log_event("login_failed", user["id"] if user else None, throttle.email_key(email))
            flash("Incorrect email or password.", "error")
        elif not user["active"]:
            flash("This account has been disabled.", "error")
        else:
            # Password is correct, but the user is NOT logged in yet: park them in a "pending"
            # state that only unlocks the second-factor pages (see mfa.py).
            sessions.log_event("login_password_ok", user["id"], throttle.email_key(email))
            start_pending(user)
            if user["mfa_method"] == "email":
                from identity.mfa import report_issue, send_login_code  # local import: mfa imports this module
                report_issue(send_login_code(user))
            return redirect(url_for("mfa.gate"))
    return render_template("login.html")


@bp.route("/logout", methods=["POST"])
def logout():
    if g.auth_session is not None:
        sessions.revoke(g.auth_session["id"], "logout")  # dead on the server, not just the browser
        sessions.log_event("logout", g.user["id"])
    g.clear_auth_cookie = True
    session.clear()
    csrf.rotate()
    flash("You have been logged out.", "info")
    return redirect(url_for("catalog.index"))
