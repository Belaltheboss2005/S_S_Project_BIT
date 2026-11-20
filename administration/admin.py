"""Admin panel: users, products, coupons. Owner: Member 4."""
import sqlite3

from flask import Blueprint, abort, flash, g, redirect, render_template, request, url_for

from identity import sessions
from identity.auth import admin_required
from db import get_db

bp = Blueprint("admin", __name__, url_prefix="/admin")


def dollars_to_cents(raw):
    try:
        cents = round(float(raw) * 100)
    except (TypeError, ValueError):
        return None
    return cents if 0 <= cents <= 100_000_00 else None


def to_int(raw, lo, hi):
    try:
        v = int(raw)
    except (TypeError, ValueError):
        return None
    return v if lo <= v <= hi else None


@bp.route("/")
@admin_required
def dashboard():
    db = get_db()
    stats = {
        "users": db.execute("SELECT COUNT(*) c FROM users").fetchone()["c"],
        "products": db.execute("SELECT COUNT(*) c FROM products").fetchone()["c"],
        "orders": db.execute("SELECT COUNT(*) c FROM orders").fetchone()["c"],
    }
    return render_template("admin/dashboard.html", stats=stats)


# ---- users ----
@bp.route("/users")
@admin_required
def users():
    rows = get_db().execute("SELECT * FROM users ORDER BY id").fetchall()
    return render_template("admin/users.html", users=rows)


@bp.route("/users/<int:user_id>", methods=["POST"])
@admin_required
def update_user(user_id):
    db = get_db()
    action = request.form.get("action")
    if user_id == g.user["id"]:
        flash("You cannot change your own role or status here.", "error")
        return redirect(url_for("admin.users"))
    if action == "toggle_active":
        db.execute("UPDATE users SET active = 1 - active WHERE id = ?", (user_id,))
    elif action == "set_role" and request.form.get("role") in ("user", "admin"):
        db.execute("UPDATE users SET role = ? WHERE id = ?", (request.form["role"], user_id))
    elif action == "add_credit":
        amount = dollars_to_cents(request.form.get("amount"))
        if amount is None:
            flash("Invalid amount.", "error")
            return redirect(url_for("admin.users"))
        db.execute("UPDATE users SET credit_cents = credit_cents + ? WHERE id = ?", (amount, user_id))
    else:
        abort(400)
    db.commit()
    if action in ("toggle_active", "set_role"):
        # Disabling or changing the role of an account ends all of its logins immediately.
        sessions.revoke_all_for_user(user_id, reason="admin_change")
    flash("User updated.", "success")
    return redirect(url_for("admin.users"))


# ---- products ----
@bp.route("/products")
@admin_required
def products():
    rows = get_db().execute("SELECT * FROM products ORDER BY id").fetchall()
    return render_template("admin/products.html", products=rows)


def _read_product_form():
    name = request.form.get("name", "").strip()
    description = request.form.get("description", "").strip()[:2000]
    category = request.form.get("category", "").strip()[:50] or "general"
    price = dollars_to_cents(request.form.get("price"))
    stock = to_int(request.form.get("stock"), 0, 100000)
    if not (1 <= len(name) <= 120) or price is None or stock is None:
        return None
    return name, description, category, price, stock


@bp.route("/products/new", methods=["GET", "POST"])
@admin_required
def new_product():
    if request.method == "POST":
        data = _read_product_form()
        if data is None:
            flash("Please check the product fields.", "error")
        else:
            db = get_db()
            db.execute("INSERT INTO products (name, description, category, price_cents, stock)"
                       " VALUES (?, ?, ?, ?, ?)", data)
            db.commit()
            flash("Product created.", "success")
            return redirect(url_for("admin.products"))
    return render_template("admin/product_form.html", product=None)


@bp.route("/products/<int:product_id>/edit", methods=["GET", "POST"])
@admin_required
def edit_product(product_id):
    db = get_db()
    product = db.execute("SELECT * FROM products WHERE id = ?", (product_id,)).fetchone()
    if product is None:
        abort(404)
    if request.method == "POST":
        data = _read_product_form()
        if data is None:
            flash("Please check the product fields.", "error")
        else:
            db.execute("UPDATE products SET name=?, description=?, category=?, price_cents=?, stock=?"
                       " WHERE id = ?", (*data, product_id))
            db.commit()
            flash("Product updated.", "success")
            return redirect(url_for("admin.products"))
    return render_template("admin/product_form.html", product=product)


@bp.route("/products/<int:product_id>/toggle", methods=["POST"])
@admin_required
def toggle_product(product_id):
    db = get_db()
    db.execute("UPDATE products SET active = 1 - active WHERE id = ?", (product_id,))
    db.commit()
    flash("Product visibility changed.", "success")
    return redirect(url_for("admin.products"))


# ---- coupons ----
@bp.route("/coupons", methods=["GET", "POST"])
@admin_required
def coupons():
    db = get_db()
    if request.method == "POST":
        code = request.form.get("code", "").strip().upper()
        percent = to_int(request.form.get("percent"), 1, 90)
        uses = to_int(request.form.get("uses"), 1, 100000)
        if not (3 <= len(code) <= 40) or percent is None or uses is None:
            flash("Code must be 3-40 chars, percent 1-90, uses at least 1.", "error")
        else:
            try:
                db.execute("INSERT INTO coupons (code, percent, uses_left) VALUES (?, ?, ?)",
                           (code, percent, uses))
                db.commit()
                flash("Coupon created.", "success")
            except sqlite3.IntegrityError:
                flash("A coupon with that code already exists.", "error")
        return redirect(url_for("admin.coupons"))
    rows = db.execute("SELECT * FROM coupons ORDER BY id DESC").fetchall()
    return render_template("admin/coupons.html", coupons=rows)


@bp.route("/coupons/<int:coupon_id>/toggle", methods=["POST"])
@admin_required
def toggle_coupon(coupon_id):
    db = get_db()
    db.execute("UPDATE coupons SET active = 1 - active WHERE id = ?", (coupon_id,))
    db.commit()
    flash("Coupon updated.", "success")
    return redirect(url_for("admin.coupons"))
