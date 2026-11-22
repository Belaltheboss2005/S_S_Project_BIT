"""Session cart and coupon application. Owner: Member 2."""
import re
import time

from flask import (Blueprint, flash, redirect, render_template, request,
                   g, session, url_for)

from db import get_db
from identity import sessions

bp = Blueprint("cart", __name__, url_prefix="/cart")

MAX_QTY = 99
COUPON_FAIL_WINDOW = 15 * 60
COUPON_MAX_FAILURES = 10
# Whitelist, not int(): Python's int() also accepts "+5", "1_0", " 7 " and non-ASCII digits such
# as "٣". Only 1-2 plain ASCII digits are a quantity; the range check below does the rest.
QTY_RE = re.compile(r"[0-9]{1,2}", re.ASCII)


def parse_qty(raw):
    if not isinstance(raw, str) or not QTY_RE.fullmatch(raw):
        return None
    qty = int(raw)
    return qty if 1 <= qty <= MAX_QTY else None


def get_cart():
    return session.setdefault("cart", {})


def cart_lines():
    """Return (lines, subtotal_cents) computed from DB prices, never from the client."""
    cart = session.get("cart", {})
    lines, subtotal = [], 0
    db = get_db()
    for pid, qty in list(cart.items()):
        p = db.execute("SELECT * FROM products WHERE id = ? AND active = 1", (pid,)).fetchone()
        if p is None:
            cart.pop(pid, None)
            session.modified = True
            continue
        line_total = p["price_cents"] * qty
        subtotal += line_total
        lines.append({"product": p, "qty": qty, "line_total": line_total})
    return lines, subtotal


def evaluate_coupon(code, subtotal):
    """Return (coupon_row, discount_cents) or (None, 0) if invalid."""
    if not code:
        return None, 0
    c = get_db().execute(
        "SELECT * FROM coupons WHERE code = ? AND active = 1 AND uses_left > 0", (code,)
    ).fetchone()
    if c is None:
        return None, 0
    return c, subtotal * c["percent"] // 100


def has_redeemed_coupon(user_id, coupon_id):
    return get_db().execute(
        "SELECT 1 FROM coupon_redemptions WHERE user_id = ? AND coupon_id = ?",
        (user_id, coupon_id),
    ).fetchone() is not None


@bp.route("/")
def view():
    lines, subtotal = cart_lines()
    coupon, discount = evaluate_coupon(session.get("coupon"), subtotal)
    if coupon is not None and g.user and has_redeemed_coupon(g.user["id"], coupon["id"]):
        coupon, discount = None, 0
    if session.get("coupon") and coupon is None:
        session.pop("coupon", None)
    return render_template("cart.html", lines=lines, subtotal=subtotal,
                           coupon=coupon, discount=discount, total=subtotal - discount)


@bp.route("/add/<int:product_id>", methods=["POST"])
def add(product_id):
    qty = parse_qty(request.form.get("quantity", "1"))
    product = get_db().execute(
        "SELECT * FROM products WHERE id = ? AND active = 1", (product_id,)).fetchone()
    if product is None:
        flash("That product does not exist.", "error")
        return redirect(url_for("catalog.index"))
    if qty is None:
        flash(f"Quantity must be a whole number between 1 and {MAX_QTY}.", "error")
        return redirect(url_for("catalog.detail", product_id=product_id))

    cart = get_cart()
    new_qty = min(cart.get(str(product_id), 0) + qty, MAX_QTY)
    if new_qty > product["stock"]:
        flash(f"Only {product['stock']} in stock.", "error")
        return redirect(url_for("catalog.detail", product_id=product_id))
    cart[str(product_id)] = new_qty
    session.modified = True
    flash(f"Added {product['name']} to your cart.", "success")
    return redirect(url_for("cart.view"))


@bp.route("/update/<int:product_id>", methods=["POST"])
def update(product_id):
    qty = parse_qty(request.form.get("quantity"))
    cart = get_cart()
    if str(product_id) not in cart:
        flash("That item is not in your cart.", "error")
    elif qty is None:
        flash(f"Quantity must be a whole number between 1 and {MAX_QTY}.", "error")
    else:
        product = get_db().execute(
            "SELECT stock FROM products WHERE id = ? AND active = 1", (product_id,)).fetchone()
        if product is None:
            # Withdrawn by an admin since it was added: drop it instead of updating it.
            cart.pop(str(product_id), None)
            session.modified = True
            flash("That product is no longer available.", "error")
        elif qty > product["stock"]:
            flash("Not enough stock for that quantity.", "error")
        else:
            cart[str(product_id)] = qty
            session.modified = True
            flash("Cart updated.", "success")
    return redirect(url_for("cart.view"))


@bp.route("/remove/<int:product_id>", methods=["POST"])
def remove(product_id):
    get_cart().pop(str(product_id), None)
    session.modified = True
    flash("Item removed.", "info")
    return redirect(url_for("cart.view"))


@bp.route("/coupon", methods=["POST"])
def apply_coupon():
    code = request.form.get("code", "").strip().upper()[:40]
    db = get_db()
    ip = request.remote_addr or ""
    since = int(time.time()) - COUPON_FAIL_WINDOW
    failures = db.execute(
        "SELECT COUNT(*) AS c FROM security_events"
        " WHERE event = 'coupon_invalid' AND ip = ? AND ts >= ?",
        (ip, since),
    ).fetchone()["c"]
    if failures >= COUPON_MAX_FAILURES:
        sessions.log_event("coupon_throttled", g.user["id"] if g.user else None)
        flash("Too many invalid coupon attempts. Please try again later.", "error")
        return redirect(url_for("cart.view"))
    _, subtotal = cart_lines()
    coupon, _ = evaluate_coupon(code, subtotal)
    if coupon is None or (g.user and has_redeemed_coupon(g.user["id"], coupon["id"])):
        sessions.log_event("coupon_invalid", g.user["id"] if g.user else None)
        flash("That coupon code is invalid, expired, or already used by this account.", "error")
    else:
        session["coupon"] = code
        flash(f"Coupon {code} applied ({coupon['percent']}% off).", "success")
    return redirect(url_for("cart.view"))


@bp.route("/coupon/remove", methods=["POST"])
def remove_coupon():
    session.pop("coupon", None)
    return redirect(url_for("cart.view"))
