"""Newsletter signup that issues a single-use coupon. Owner: Member 3."""
import re
import secrets
import sqlite3

from flask import Blueprint, flash, redirect, render_template, request, url_for

from db import get_db

bp = Blueprint("marketing", __name__)

EMAIL_RE = re.compile(r"^[^@\s]+@[^@\s]+\.[^@\s]+$")


@bp.route("/newsletter", methods=["GET", "POST"])
def newsletter():
    coupon_code = None
    if request.method == "POST":
        email = request.form.get("email", "").strip().lower()
        if not EMAIL_RE.match(email) or len(email) > 254:
            flash("Please enter a valid email address.", "error")
        else:
            db = get_db()
            existing = db.execute("SELECT 1 FROM newsletter WHERE email = ?", (email,)).fetchone()
            if existing:
                flash("This email is already subscribed. Your coupon was issued the first time.", "info")
            else:
                code = "NEWS-" + secrets.token_hex(16).upper()
                try:
                    db.execute("INSERT INTO coupons (code, percent, uses_left) VALUES (?, 10, 1)", (code,))
                    db.execute("INSERT INTO newsletter (email, coupon_code) VALUES (?, ?)", (email, code))
                    db.commit()
                    coupon_code = code
                    flash("Thanks for subscribing! Here is your 10% coupon.", "success")
                except sqlite3.IntegrityError:
                    db.rollback()
                    flash("Could not complete signup. Please try again.", "error")
    return render_template("newsletter.html", coupon_code=coupon_code)
