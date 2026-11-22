"""Forgotten-password reset with a verified-identity step. Owner: Member 1.

A reset must never be weaker than a login. Login needs two factors (password + email code or
passkey), so a reset needs two independent proofs as well:

  1. an emailed one-time code   -> proves control of the mailbox (something you have/access);
  2. one of the account's recovery codes -> proves possession of the printed backup.

Email alone is NOT enough: whoever breaks into a mailbox would otherwise get the account too,
including its store credit. Users without recovery codes cannot self-reset; they are told to
contact support, where the help-desk policy requires an identity check (README section 7.4).

Anti-enumeration: unknown, unconfirmed, disabled and Google-only addresses get the same pages and
the same messages; no code is sent and every code is "wrong or expired". After a reset all
sessions and outstanding codes are revoked, the owner is emailed, and the user must log in again
with the new password AND their second factor (the reset does not log anyone in).
"""
import time

from flask import (Blueprint, current_app, flash, redirect, render_template, request,
                   session, url_for)
from identity.password_hash import generate_password_hash

from db import get_db
from identity import mfa, passwords, recovery, sessions
from identity.auth import EMAIL_RE
from services import mailer

bp = Blueprint("reset", __name__, url_prefix="/reset")

GENERIC_SENT = ("If an account exists for that address, we have emailed it a 6-digit code. "
                "It expires in 10 minutes.")


def _entry():
    entry = session.get("reset")
    if isinstance(entry, dict) and int(time.time()) - entry.get("ts", 0) <= current_app.config["MFA_PENDING_TTL"]:
        return entry
    session.pop("reset", None)
    return None


def _eligible(email):
    return get_db().execute(
        "SELECT * FROM users WHERE email = ? AND active = 1 AND confirmed = 1 AND auth_provider = 'local'",
        (email,)).fetchone()


def _send(entry):
    """Issue a reset code. Messages depend only on this browser's own timing, never on whether the
    account exists or the mail server answered, so they cannot be used as an oracle."""
    now = int(time.time())
    if now - entry.get("sent", 0) < current_app.config["EMAIL_CODE_RESEND_SECONDS"]:
        return False
    session["reset"] = dict(entry, sent=now)
    user = _eligible_by_id(entry.get("uid"))
    if user is not None:
        mfa.issue_code(user, "reset")  # failures are logged inside; the user can press resend
    return True


def _requests_from_ip():
    since = int(time.time()) - current_app.config["LOGIN_FAIL_WINDOW"]
    return get_db().execute(
        "SELECT COUNT(*) AS c FROM security_events WHERE event = 'reset_requested' AND ip = ? AND ts >= ?",
        (request.remote_addr or "", since)).fetchone()["c"]


@bp.route("/", methods=["GET", "POST"])
def start():
    if request.method == "POST":
        email = request.form.get("email", "").strip().lower()[:254]
        if not EMAIL_RE.match(email):
            flash("Please enter a valid email address.", "error")
            return render_template("reset_request.html")
        if _requests_from_ip() >= current_app.config["LOGIN_IP_MAX_FAILS"]:
            flash("Too many reset requests from your network. Please try again later.", "error")
            return render_template("reset_request.html"), 429
        user = _eligible(email)
        sessions.log_event("reset_requested", user["id"] if user else None, email[:100])
        entry = {"uid": user["id"] if user else None, "ts": int(time.time()), "email_ok": False}
        session["reset"] = entry
        _send(entry)
        flash(GENERIC_SENT, "info")
        return redirect(url_for("reset.verify"))
    return render_template("reset_request.html")


@bp.route("/verify", methods=["GET", "POST"])
def verify():
    """Step 1: the emailed code."""
    entry = _entry()
    if entry is None:
        return redirect(url_for("reset.start"))
    uid = entry.get("uid")
    if entry.get("email_ok") and uid:
        return redirect(url_for("reset.new_password"))
    if request.method == "POST":
        if uid and mfa.locked_out(uid):
            session.pop("reset", None)
            flash("Too many failed attempts. Please try again in 15 minutes.", "error")
            return redirect(url_for("auth.login"))
        if request.form.get("resend"):
            if _send(entry):
                flash("A new code was sent.", "success")
            else:
                flash("A code was sent a moment ago. Use it, or wait a few seconds for a new one.", "info")
        elif uid and mfa.check_code(uid, "reset", request.form.get("code", "")):
            session["reset"] = dict(entry, email_ok=True, ts=int(time.time()))
            return redirect(url_for("reset.new_password"))
        else:
            if uid:
                sessions.log_event("mfa_failed", uid, "reset-email")
            flash("That code is wrong or expired.", "error")
    return render_template("reset_verify.html")


def _eligible_by_id(uid):
    if not uid:
        return None
    return get_db().execute(
        "SELECT * FROM users WHERE id = ? AND active = 1 AND confirmed = 1 AND auth_provider = 'local'",
        (uid,)).fetchone()


@bp.route("/new", methods=["GET", "POST"])
def new_password():
    """Step 2: a recovery code plus the new password."""
    entry = _entry()
    user = _eligible_by_id(entry.get("uid")) if entry else None
    if user is None or not entry.get("email_ok"):
        return redirect(url_for("reset.start"))
    if not recovery.remaining(user["id"]):
        return render_template("reset_new.html", no_codes=True)
    if request.method == "POST":
        if mfa.locked_out(user["id"]):
            session.pop("reset", None)
            flash("Too many failed attempts. Please try again in 15 minutes.", "error")
            return redirect(url_for("auth.login"))
        new = request.form.get("new_password", "")
        problem = passwords.problem(new, email=user["email"], username=user["username"])
        if problem:
            flash(problem, "error")
        elif not recovery.consume(user["id"], request.form.get("recovery_code", "")):
            sessions.log_event("mfa_failed", user["id"], "reset-recovery")
            flash("That recovery code is not valid.", "error")
        else:
            db = get_db()
            db.execute("UPDATE users SET password_hash = ? WHERE id = ?", (generate_password_hash(new), user["id"]))
            db.execute("UPDATE email_codes SET used = 1 WHERE user_id = ?", (user["id"],))
            db.execute(
                "DELETE FROM auth_challenges WHERE user_id = ? AND kind = 'login'",
                (user["id"],),
            )
            db.commit()
            sessions.revoke_all_for_user(user["id"], reason="password_reset")
            sessions.log_event("password_reset", user["id"])
            session.pop("reset", None)
            try:
                mailer.send_mail(user["email"], "Your SecureShop password was reset",
                                 "Your SecureShop password was just reset using an emailed code and a "
                                 "recovery code. All your devices were signed out.\n\n"
                                 "If this was not you, contact support immediately.\n")
            except mailer.MailError as exc:
                current_app.logger.error("reset notice could not be sent: %s", exc)
            flash("Password changed. Please log in with your new password and your usual second step.",
                  "success")
            return redirect(url_for("auth.login"))
    return render_template("reset_new.html", no_codes=False,
                           min_len=current_app.config["PASSWORD_MIN_LENGTH"])
