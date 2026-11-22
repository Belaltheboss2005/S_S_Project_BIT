"""Second factor after the password: emailed one-time code OR passkey (user's choice).
Owner: Member 1 (flow + email codes). Passkey endpoints live in passkeys.py (Member 3).

Login is two steps:
  1. Password correct  -> a short-lived, database-backed challenge. NOT logged in; only /mfa/* pages work.
  2. Second factor ok  -> auth.finish_login() creates the real server-side session.

First-time users (mfa_method is NULL) must choose a method. Because anyone who knows only the
password must not be able to enrol their OWN factor, enrolment always starts by proving access to
the account's email address with a one-time code. Only then may a passkey be registered.
"""
import hashlib
import hmac
import secrets
import time

from flask import (Blueprint, abort, current_app, flash, g, redirect,
                   render_template, request, session, url_for)
from identity.password_hash import check_password_hash

from services import mailer
from identity import challenges, recovery, sessions
from identity.auth import finish_login, login_required
from db import get_db

bp = Blueprint("mfa", __name__, url_prefix="/mfa")

METHODS = ("email", "passkey")


def _now():
    return int(time.time())


def _fresh(entry):
    return isinstance(entry, dict) and _now() - entry.get("ts", 0) <= current_app.config["MFA_PENDING_TTL"]


def _active_user(uid):
    return get_db().execute("SELECT * FROM users WHERE id = ? AND active = 1", (uid,)).fetchone()


def actor():
    """Who is allowed to touch the MFA pages right now?

    Returns (user, kind): kind 'login' = password OK but second factor outstanding,
    kind 'switch' = a fully logged-in user (re-entered password) changing method.
    """
    pending = challenges.current("login")
    if pending is not None:
        user = _active_user(pending["user_id"])
        if user is not None:
            return user, "login"
        challenges.delete("login")
    switch = challenges.current("switch")
    if (switch is not None and g.user is not None
            and g.user["id"] == switch["user_id"]
            and g.auth_session["id"] == switch["session_id"]):
        return g.user, "switch"
    return None, None


def update_entry(kind, **changes):
    challenges.update(kind, **changes)


def mask_email(email):
    name, _, domain = email.partition("@")
    return f"{name[:1]}***@{domain}"


# --------------------------------------------------------------------------- failure throttle
def locked_out(user_id):
    cfg = current_app.config
    since = _now() - cfg["MFA_FAIL_WINDOW"]
    n = get_db().execute(
        "SELECT COUNT(*) AS c FROM security_events WHERE user_id = ? AND event = 'mfa_failed' AND ts >= ?",
        (user_id, since)).fetchone()["c"]
    return n >= cfg["MFA_MAX_FAILS"]


def record_failure(user, method):
    sessions.log_event("mfa_failed", user["id"], method)


# --------------------------------------------------------------------------- registration decoy
# Someone tried to register an address that already has a confirmed account. They are shown the
# same pages as a genuine new sign-up, so the response does not reveal that the account exists.
# Nothing here can ever log anyone in: no code is issued, every code is "wrong or expired", and
# the real owner gets a notice email (at most one per hour) instead of a code.
NOTICE_INTERVAL = 60 * 60


def decoy():
    entry = session.get("decoy")
    if _fresh(entry):
        return entry
    session.pop("decoy", None)
    return None


def _decoy_send_notice(entry):
    """Mirror issue_code(): same cooldown answers; email the owner instead of sending a code."""
    now = _now()
    if now - entry.get("sent", 0) < current_app.config["EMAIL_CODE_RESEND_SECONDS"]:
        return "cooldown"
    entry = dict(entry, sent=now)
    session["decoy"] = entry
    owner = _active_user(entry.get("uid")) if entry.get("uid") else None
    if owner is None:
        return "sent"
    recent = get_db().execute(
        "SELECT COUNT(*) AS c FROM security_events WHERE user_id = ? AND event = 'register_notice_sent'"
        " AND ts >= ?", (owner["id"], now - NOTICE_INTERVAL)).fetchone()["c"]
    if not recent:
        try:
            mailer.send_mail(
                owner["email"], "Someone tried to sign up with your email",
                "Someone just tried to create a new SecureShop account with this email address.\n\n"
                "You already have an account, so nothing was changed. If this was you, simply log in "
                "instead. If it was not you, you can ignore this message.\n")
            sessions.log_event("register_notice_sent", owner["id"])
        except mailer.MailError as exc:
            current_app.logger.error("register notice could not be sent: %s", exc)
    return "sent"


def _decoy_page(entry):
    if request.method == "POST":
        if request.form.get("resend"):
            report_issue(_decoy_send_notice(entry), "A new code was sent.")
        else:
            fails = entry.get("fails", 0) + 1
            session["decoy"] = dict(entry, fails=fails)
            if fails > current_app.config["MFA_MAX_FAILS"]:  # real flow: locked_out() on the 11th try
                session.pop("decoy", None)
                flash("Too many failed attempts. Please try again in 15 minutes.", "error")
                return redirect(url_for("auth.login"))
            flash("That code is wrong or expired.", "error")
    owner = _active_user(entry.get("uid")) if entry.get("uid") else None
    masked = mask_email(owner["email"]) if owner else "***"
    return render_template("mfa_email.html", mode="setup", masked=masked)


# --------------------------------------------------------------------------- email one-time codes
def _code_hash(user_id, purpose, code):
    # Key separation: never use SECRET_KEY (which also signs the session cookie) directly; derive
    # a sub-key that is only ever used for this one purpose.
    master = current_app.config["SECRET_KEY"].encode("utf-8")
    key = hmac.new(master, b"secureshop/email-code/v1", hashlib.sha256).digest()
    return hmac.new(key, f"{user_id}:{purpose}:{code}".encode("utf-8"), hashlib.sha256).hexdigest()


def issue_code(user, purpose):
    """Email a fresh 6-digit code. Returns "sent", "cooldown" or "failed" (mail server problem)."""
    cfg = current_app.config
    db = get_db()
    now = _now()
    last = db.execute(
        "SELECT created_at, used FROM email_codes WHERE user_id = ? AND purpose = ? ORDER BY id DESC LIMIT 1",
        (user["id"], purpose)).fetchone()
    # Cooldown only protects an outstanding code; once it was used or burned a new one may be issued.
    if last and not last["used"] and now - last["created_at"] < cfg["EMAIL_CODE_RESEND_SECONDS"]:
        return "cooldown"
    code = f"{secrets.randbelow(1_000_000):06d}"  # CSPRNG, not random.randint
    db.execute("UPDATE email_codes SET used = 1 WHERE user_id = ? AND purpose = ? AND used = 0",
               (user["id"], purpose))
    code_id = db.execute(
        "INSERT INTO email_codes (user_id, purpose, code_hash, created_at, expires_at) VALUES (?, ?, ?, ?, ?)",
        (user["id"], purpose, _code_hash(user["id"], purpose, code), now, now + cfg["EMAIL_CODE_TTL"])).lastrowid
    db.commit()
    minutes = cfg["EMAIL_CODE_TTL"] // 60
    try:
        mailer.send_mail(
            user["email"], "Your SecureShop verification code",
            f"Your SecureShop verification code is: {code}\n\n"
            f"It expires in {minutes} minutes and can be used once.\n"
            "If you did not just try to sign in or change your security settings, "
            "someone may know your password: change it right away.\n")
    except mailer.MailError as exc:
        # The code never reached the user: discard it so nothing unusable is left behind.
        db.execute("DELETE FROM email_codes WHERE id = ?", (code_id,))
        db.commit()
        current_app.logger.error("verification email could not be sent: %s", exc)
        sessions.log_event("mail_failed", user["id"], str(exc))
        return "failed"
    return "sent"


def report_issue(result, sent_message=None):
    """Turn issue_code()'s result into a message for the user."""
    if result == "sent":
        if sent_message:
            flash(sent_message, "success")
    elif result == "cooldown":
        flash("A code was sent a moment ago. Use it, or wait a few seconds for a new one.", "info")
    else:
        flash("We could not send the email right now. Please try again in a minute.", "error")


def check_code(user_id, purpose, submitted):
    """True only for the newest, unused, unexpired code, within the attempt limit. Single use."""
    cfg = current_app.config
    db = get_db()
    row = db.execute(
        "SELECT * FROM email_codes WHERE user_id = ? AND purpose = ? AND used = 0 AND expires_at > ?"
        " ORDER BY id DESC LIMIT 1", (user_id, purpose, _now())).fetchone()
    if row is None:
        return False
    attempts = row["attempts"] + 1
    good = hmac.compare_digest(row["code_hash"],
                               _code_hash(user_id, purpose, (submitted or "").strip()[:12]))
    burn = good or attempts >= cfg["EMAIL_CODE_MAX_ATTEMPTS"]
    db.execute("UPDATE email_codes SET attempts = ?, used = ? WHERE id = ?",
               (attempts, 1 if burn else 0, row["id"]))
    db.commit()
    return good


def send_login_code(user):
    return issue_code(user, "login")


# --------------------------------------------------------------------------- finishing
def complete_login(user, method):
    """Second factor passed: create the real session. Returns the URL to go to next."""
    pending = challenges.current("login")
    if pending is not None and pending["provider"] == "google":
        method = method.replace("password+", "google+", 1)
    challenges.delete("login")
    finish_login(user, method)
    return url_for("catalog.index")


def finalize_setup(user, kind, method):
    """Persist the chosen method. Returns the URL to go to next."""
    db = get_db()
    # Finishing setup is what confirms the account: the emailed code proved the address.
    db.execute("UPDATE users SET mfa_method = ?, confirmed = 1 WHERE id = ?", (method, user["id"]))
    if method == "email":
        db.execute("DELETE FROM passkeys WHERE user_id = ?", (user["id"],))  # no stale credentials
    db.commit()
    sessions.log_event("mfa_enabled", user["id"], method)
    fresh = _active_user(user["id"])
    if kind == "login":
        nxt = complete_login(fresh, f"password+{method} (setup)")
        if not recovery.remaining(user["id"]):
            flash("Tip: create recovery codes on your Account page, so you can still sign in if you "
                  "lose your passkey or email access.", "info")
        return nxt
    challenges.delete("switch")
    # Changing a security factor ends every other login.
    sessions.revoke_all_for_user(user["id"], except_id=g.auth_session["id"], reason="mfa_change")
    flash(f"Two-step verification is now: {method}. Your other devices were signed out.", "success")
    return url_for("account.profile")


def setup_context():
    """(user, kind, entry) for a setup page, or aborts. Enforces the anti-takeover rule."""
    user, kind = actor()
    if user is None:
        abort(403)
    if kind == "login" and user["mfa_method"] is not None:
        abort(403)  # password alone must never let you enrol a different factor
    return user, kind, challenges.current(kind) or {}


def can_register_passkey():
    """(user, kind) if this request may register a passkey right now, else (None, None)."""
    user, kind = actor()
    if user is None:
        return None, None
    entry = challenges.current(kind)
    if entry is None or entry["method"] != "passkey":
        return None, None
    if kind == "login":
        if user["mfa_method"] is not None or not entry["email_ok"]:
            return None, None
    return user, kind


# --------------------------------------------------------------------------- routes
@bp.route("/")
def gate():
    user, kind = actor()
    if user is None and decoy():
        return render_template("mfa_choose.html")
    if user is None:
        flash("Please log in first.", "error")
        return redirect(url_for("auth.login"))
    if kind == "switch":
        return redirect(url_for("account.profile"))
    if user["mfa_method"] is None:
        return render_template("mfa_choose.html")
    if user["mfa_method"] == "email":
        return render_template("mfa_email.html", mode="verify", masked=mask_email(user["email"]))
    return render_template("mfa_passkey.html", mode="authenticate")


@bp.route("/verify/email", methods=["POST"])
def verify_email():
    user, kind = actor()
    if user is None or kind != "login" or user["mfa_method"] != "email":
        abort(403)
    if locked_out(user["id"]):
        flash("Too many failed attempts. Please try again in 15 minutes.", "error")
        challenges.delete("login")
        return redirect(url_for("auth.login"))
    if check_code(user["id"], "login", request.form.get("code", "")):
        return redirect(complete_login(user, "password+email"))
    record_failure(user, "email")
    flash("That code is wrong or expired. Check the latest email, or request a new code.", "error")
    return redirect(url_for("mfa.gate"))


@bp.route("/verify/recovery", methods=["POST"])
def verify_recovery():
    """Lost the passkey / no email access: a one-time recovery code replaces the second factor."""
    user, kind = actor()
    if user is None or kind != "login" or user["mfa_method"] is None:
        abort(403)
    if locked_out(user["id"]):
        flash("Too many failed attempts. Please try again in 15 minutes.", "error")
        challenges.delete("login")
        return redirect(url_for("auth.login"))
    if recovery.consume(user["id"], request.form.get("recovery_code", "")):
        left = recovery.remaining(user["id"])
        sessions.log_event("recovery_code_used", user["id"], f"{left} left")
        try:
            mailer.send_mail(user["email"], "A SecureShop recovery code was used",
                             "One of your recovery codes was just used to sign in to SecureShop "
                             f"({left} left).\n\nIf this was not you, someone has your password and a "
                             "recovery code: sign in, change your password and create new codes.\n")
        except mailer.MailError as exc:
            current_app.logger.error("recovery notice could not be sent: %s", exc)
        nxt = complete_login(user, "password+recovery_code")
        flash(f"Signed in with a recovery code. You have {left} left. If you lost your passkey, "
              "switch your two-step method on the Account page.", "info")
        return redirect(nxt)
    record_failure(user, "recovery_code")
    flash("That recovery code is not valid.", "error")
    return redirect(url_for("mfa.gate"))


@bp.route("/resend", methods=["POST"])
def resend():
    user, kind = actor()
    if user is None or kind != "login" or user["mfa_method"] != "email":
        abort(403)
    report_issue(send_login_code(user), "A new code was sent to your email.")
    return redirect(url_for("mfa.gate"))


def begin_setup(user, kind, method):
    """Start enrolment of `method`; returns the page to show next."""
    update_entry(kind, method=method, email_ok=False)
    if kind == "switch" and method == "passkey":
        return url_for("mfa.setup_passkey")  # password was just re-entered; no email step needed
    report_issue(issue_code(user, "setup"))
    return url_for("mfa.setup_confirm")


@bp.route("/setup/start", methods=["POST"])
def setup_start():
    entry = decoy()
    if entry is not None and actor()[0] is None:
        if request.form.get("method") not in METHODS:
            abort(400)
        _decoy_send_notice(entry)
        return redirect(url_for("mfa.setup_confirm"))
    user, kind, _ = setup_context()
    if kind != "login":
        abort(403)
    method = request.form.get("method")
    if method not in METHODS:
        abort(400)
    return redirect(begin_setup(user, kind, method))


@bp.route("/setup/confirm", methods=["GET", "POST"])
def setup_confirm():
    d = decoy()
    if d is not None and actor()[0] is None:
        return _decoy_page(d)
    user, kind, entry = setup_context()
    method = entry["method"] if entry else None
    if method not in METHODS:
        return redirect(url_for("mfa.gate"))
    if request.method == "POST":
        if locked_out(user["id"]):
            flash("Too many failed attempts. Please try again in 15 minutes.", "error")
            challenges.delete(kind)
            return redirect(url_for("auth.login"))
        if request.form.get("resend"):
            report_issue(issue_code(user, "setup"), "A new code was sent.")
        elif check_code(user["id"], "setup", request.form.get("code", "")):
            if method == "email":
                return redirect(finalize_setup(user, kind, "email"))
            update_entry(kind, email_ok=True)  # email ownership proven -> passkey may be registered
            return redirect(url_for("mfa.setup_passkey"))
        else:
            record_failure(user, "setup-email")
            flash("That code is wrong or expired.", "error")
    return render_template("mfa_email.html", mode="setup", masked=mask_email(user["email"]))


@bp.route("/setup/passkey")
def setup_passkey():
    user, kind = can_register_passkey()
    if user is None:
        abort(403)
    return render_template("mfa_passkey.html", mode="register")


@bp.route("/switch", methods=["POST"])
@login_required
def switch():
    """Logged-in user changes their second factor. Requires the current password again."""
    method = request.form.get("method")
    if method not in METHODS:
        abort(400)
    if g.user["auth_provider"] != "local":
        abort(403)
    if not check_password_hash(g.user["password_hash"], request.form.get("password", "")):
        sessions.log_event("mfa_switch_bad_password", g.user["id"])
        flash("Password is incorrect.", "error")
        return redirect(url_for("account.profile"))
    if method == g.user["mfa_method"] and method == "email":
        flash("Email codes are already your two-step method.", "info")
        return redirect(url_for("account.profile"))
    challenges.create(
        g.user["id"], "switch", session_id=g.auth_session["id"])
    return redirect(begin_setup(g.user, "switch", method))
