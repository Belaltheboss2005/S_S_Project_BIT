"""User account page: profile view/update, password change, own orders. Owner: Member 1."""
from flask import Blueprint, flash, g, redirect, render_template, request, url_for
from werkzeug.security import check_password_hash, generate_password_hash

from identity import sessions
from identity.auth import login_required
from db import get_db

bp = Blueprint("account", __name__, url_prefix="/account")


@bp.route("/", methods=["GET", "POST"])
@login_required
def profile():
    db = get_db()
    if request.method == "POST":
        action = request.form.get("action")
        if action == "profile":
            full_name = request.form.get("full_name", "").strip()[:100]
            address = request.form.get("address", "").strip()[:300]
            username = request.form.get("username", "").strip()
            if not (3 <= len(username) <= 30):
                flash("Username must be 3-30 characters.", "error")
            else:
                # Only these three fields are ever updated from user input.
                db.execute("UPDATE users SET username = ?, full_name = ?, address = ? WHERE id = ?",
                           (username, full_name, address, g.user["id"]))
                db.commit()
                flash("Profile updated.", "success")
        elif action == "password":
            current = request.form.get("current_password", "")
            new = request.form.get("new_password", "")
            if not check_password_hash(g.user["password_hash"], current):
                flash("Current password is incorrect.", "error")
            elif len(new) < 8:
                flash("New password must be at least 8 characters.", "error")
            else:
                db.execute("UPDATE users SET password_hash = ? WHERE id = ?",
                           (generate_password_hash(new), g.user["id"]))
                db.commit()
                # A changed password must kill every other login, including a thief's.
                sessions.revoke_all_for_user(g.user["id"], except_id=g.auth_session["id"],
                                             reason="password_change")
                sessions.log_event("password_changed", g.user["id"])
                flash("Password changed. All your other devices were signed out.", "success")
        elif action == "revoke_others":
            sessions.revoke_all_for_user(g.user["id"], except_id=g.auth_session["id"],
                                         reason="user_revoked_others")
            sessions.log_event("sessions_revoked_by_user", g.user["id"])
            flash("All other devices were signed out.", "success")
        return redirect(url_for("account.profile"))

    orders = db.execute(
        "SELECT * FROM orders WHERE user_id = ? ORDER BY id DESC LIMIT 5", (g.user["id"],)).fetchall()
    return render_template("account.html", orders=orders,
                           active_sessions=sessions.list_active(g.user["id"]))
