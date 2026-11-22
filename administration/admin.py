"""Admin panel: users, products, coupons. Owner: Member 4."""
import json
import sqlite3
import time

from flask import (Blueprint, abort, flash, g, redirect, render_template,
                   request, url_for)

from identity import sessions
from identity.auth import admin_required
from db import get_db

bp = Blueprint("admin", __name__, url_prefix="/admin")


def _audit(action, object_type, object_id, before=None, after=None):
    get_db().execute(
        "INSERT INTO admin_audit_events "
        "(ts, actor_user_id, action, object_type, object_id, before_json, after_json, ip)"
        " VALUES (?, ?, ?, ?, ?, ?, ?, ?)",
        (int(time.time()), g.user["id"], action, object_type, str(object_id),
         json.dumps(before or {}, sort_keys=True, separators=(",", ":")),
         json.dumps(after or {}, sort_keys=True, separators=(",", ":")),
         request.remote_addr or ""),
    )


def _snapshot(row, keys):
    return {key: row[key] for key in keys}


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


@bp.route("/security-log")
@admin_required
def security_log():
    db = get_db()
    event_names = db.execute(
        "SELECT event AS name FROM security_events "
        "UNION SELECT action AS name FROM admin_audit_events ORDER BY name"
    ).fetchall()
    event_types = [row["name"] for row in event_names]
    selected_event = request.args.get("event", "")[:80]
    if selected_event not in event_types:
        selected_event = ""

    events = db.execute(
        "SELECT * FROM ("
        " SELECT se.ts, COALESCE(u.username, u.email, 'anonymous') AS actor,"
        " se.event AS event, 'security' AS object_type, '' AS object_id, se.ip,"
        " CASE WHEN se.event LIKE '%failed%' OR se.event LIKE '%blocked%'"
        " OR se.event LIKE '%invalid%' OR se.event LIKE '%denied%'"
        " OR se.event LIKE '%throttled%' OR se.event LIKE '%bad_password%'"
        " OR se.event LIKE '%suspected%' THEN 'failed' ELSE 'success' END AS result,"
        " se.detail AS detail, '' AS before_json, '' AS after_json"
        " FROM security_events se LEFT JOIN users u ON u.id = se.user_id"
        " WHERE (? = '' OR se.event = ?)"
        " UNION ALL"
        " SELECT aa.ts, COALESCE(u.username, 'user#' || aa.actor_user_id) AS actor,"
        " aa.action AS event, aa.object_type, aa.object_id, aa.ip, aa.result,"
        " '' AS detail, aa.before_json, aa.after_json"
        " FROM admin_audit_events aa LEFT JOIN users u ON u.id = aa.actor_user_id"
        " WHERE (? = '' OR aa.action = ?)"
        ") ORDER BY ts DESC LIMIT 500",
        (selected_event, selected_event, selected_event, selected_event),
    ).fetchall()
    alert_window_start = int(time.time()) - 5 * 60
    alerts = db.execute(
        "SELECT ip, COUNT(*) AS attempts FROM security_events"
        " WHERE event = 'login_failed' AND ts >= ?"
        " GROUP BY ip HAVING COUNT(*) > 5 ORDER BY attempts DESC, ip",
        (alert_window_start,),
    ).fetchall()
    alert_ips = {row["ip"] for row in alerts}
    checkout_alerts = db.execute(
        "SELECT ip, COUNT(*) AS bursts, GROUP_CONCAT(DISTINCT detail) AS reasons"
        " FROM security_events WHERE event = 'checkout_burst_suspected' AND ts >= ?"
        " GROUP BY ip ORDER BY bursts DESC, ip",
        (alert_window_start,),
    ).fetchall()
    checkout_alert_ips = {row["ip"] for row in checkout_alerts}
    return render_template(
        "admin/security_log.html", events=events, event_types=event_types,
        selected_event=selected_event, alerts=alerts, alert_ips=alert_ips,
        checkout_alerts=checkout_alerts, checkout_alert_ips=checkout_alert_ips,
    )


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
    user = db.execute(
        "SELECT id, email, username, role, active, credit_cents FROM users WHERE id = ?",
        (user_id,),
    ).fetchone()
    if user is None:
        abort(404)
    before = _snapshot(user, ("email", "username", "role", "active", "credit_cents"))
    if action == "toggle_active":
        db.execute("UPDATE users SET active = 1 - active WHERE id = ?", (user_id,))
        audit_action = "TOGGLE_USER_ACTIVE"
    elif action == "set_role" and request.form.get("role") in ("user", "admin"):
        db.execute("UPDATE users SET role = ? WHERE id = ?", (request.form["role"], user_id))
        audit_action = "UPDATE_USER_ROLE"
    elif action == "add_credit":
        amount = dollars_to_cents(request.form.get("amount"))
        if amount is None:
            flash("Invalid amount.", "error")
            return redirect(url_for("admin.users"))
        db.execute("UPDATE users SET credit_cents = credit_cents + ? WHERE id = ?", (amount, user_id))
        audit_action = "ADD_USER_CREDIT"
    else:
        abort(400)
    updated = db.execute(
        "SELECT email, username, role, active, credit_cents FROM users WHERE id = ?",
        (user_id,),
    ).fetchone()
    after = _snapshot(updated, ("email", "username", "role", "active", "credit_cents"))
    _audit(audit_action, "user", user_id, before, after)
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
            cur = db.execute("INSERT INTO products (name, description, category, price_cents, stock)"
                             " VALUES (?, ?, ?, ?, ?)", data)
            product_id = cur.lastrowid
            product = db.execute(
                "SELECT name, description, category, price_cents, stock, active"
                " FROM products WHERE id = ?", (product_id,)
            ).fetchone()
            _audit("CREATE_PRODUCT", "product", product_id, after=dict(product))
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
            updated = db.execute(
                "SELECT name, description, category, price_cents, stock, active"
                " FROM products WHERE id = ?", (product_id,)
            ).fetchone()
            _audit(
                "UPDATE_PRODUCT", "product", product_id,
                _snapshot(product, ("name", "description", "category", "price_cents", "stock", "active")),
                _snapshot(updated, ("name", "description", "category", "price_cents", "stock", "active")),
            )
            db.commit()
            flash("Product updated.", "success")
            return redirect(url_for("admin.products"))
    return render_template("admin/product_form.html", product=product)


@bp.route("/products/<int:product_id>/toggle", methods=["POST"])
@admin_required
def toggle_product(product_id):
    db = get_db()
    product = db.execute("SELECT * FROM products WHERE id = ?", (product_id,)).fetchone()
    if product is None:
        abort(404)
    before = _snapshot(product, ("name", "price_cents", "stock", "active"))
    db.execute("UPDATE products SET active = 1 - active WHERE id = ?", (product_id,))
    updated = db.execute(
        "SELECT name, price_cents, stock, active FROM products WHERE id = ?", (product_id,)
    ).fetchone()
    _audit(
        "TOGGLE_PRODUCT_ACTIVE", "product", product_id, before,
        _snapshot(updated, ("name", "price_cents", "stock", "active")),
    )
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
                coupon = db.execute(
                    "SELECT code, percent, uses_left, active FROM coupons WHERE code = ?", (code,)
                ).fetchone()
                _audit("CREATE_COUPON", "coupon", coupon["code"], after=dict(coupon))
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
    coupon = db.execute("SELECT * FROM coupons WHERE id = ?", (coupon_id,)).fetchone()
    if coupon is None:
        abort(404)
    before = _snapshot(coupon, ("code", "percent", "uses_left", "active"))
    db.execute("UPDATE coupons SET active = 1 - active WHERE id = ?", (coupon_id,))
    updated = db.execute(
        "SELECT code, percent, uses_left, active FROM coupons WHERE id = ?", (coupon_id,)
    ).fetchone()
    _audit(
        "TOGGLE_COUPON_ACTIVE", "coupon", coupon_id, before,
        _snapshot(updated, ("code", "percent", "uses_left", "active")),
    )
    db.commit()
    flash("Coupon updated.", "success")
    return redirect(url_for("admin.coupons"))
