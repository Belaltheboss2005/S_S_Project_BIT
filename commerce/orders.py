"""Checkout (store credit), confirmation and order history. Owner: Member 3."""
from flask import (Blueprint, abort, flash, g, redirect, render_template,
                   session, url_for)

from identity.auth import login_required
from cart.cart import cart_lines, evaluate_coupon
from db import get_db

bp = Blueprint("orders", __name__)


@bp.route("/checkout", methods=["GET", "POST"])
@login_required
def checkout():
    from flask import request
    lines, subtotal = cart_lines()
    if not lines:
        flash("Your cart is empty.", "error")
        return redirect(url_for("cart.view"))

    coupon, discount = evaluate_coupon(session.get("coupon"), subtotal)
    total = subtotal - discount

    if request.method == "GET":
        return render_template("checkout.html", lines=lines, subtotal=subtotal,
                               coupon=coupon, discount=discount, total=total)

    db = get_db()
    try:
        db.execute("BEGIN IMMEDIATE")
        # Re-read everything inside the transaction so balance/stock/coupon are consistent.
        user = db.execute("SELECT credit_cents FROM users WHERE id = ?", (g.user["id"],)).fetchone()
        if user["credit_cents"] < total:
            db.rollback()
            flash("Insufficient store credit for this order.", "error")
            return redirect(url_for("orders.checkout"))

        for l in lines:
            cur = db.execute(
                "UPDATE products SET stock = stock - ? WHERE id = ? AND stock >= ?",
                (l["qty"], l["product"]["id"], l["qty"]))
            if cur.rowcount != 1:
                db.rollback()
                flash(f"Sorry, {l['product']['name']} no longer has enough stock.", "error")
                return redirect(url_for("cart.view"))

        coupon_code = None
        if coupon is not None:
            cur = db.execute(
                "UPDATE coupons SET uses_left = uses_left - 1 WHERE id = ? AND uses_left > 0 AND active = 1",
                (coupon["id"],))
            if cur.rowcount != 1:
                db.rollback()
                session.pop("coupon", None)
                flash("That coupon is no longer valid.", "error")
                return redirect(url_for("cart.view"))
            coupon_code = coupon["code"]

        db.execute("UPDATE users SET credit_cents = credit_cents - ? WHERE id = ?", (total, g.user["id"]))
        cur = db.execute(
            "INSERT INTO orders (user_id, subtotal_cents, discount_cents, total_cents, coupon_code)"
            " VALUES (?, ?, ?, ?, ?)", (g.user["id"], subtotal, discount, total, coupon_code))
        order_id = cur.lastrowid
        db.executemany(
            "INSERT INTO order_items (order_id, product_id, name, price_cents, quantity) VALUES (?, ?, ?, ?, ?)",
            [(order_id, l["product"]["id"], l["product"]["name"], l["product"]["price_cents"], l["qty"])
             for l in lines])
        db.commit()
    except Exception:
        db.rollback()
        raise

    session.pop("cart", None)
    session.pop("coupon", None)
    return redirect(url_for("orders.confirmation", order_id=order_id))


def _get_own_order(order_id):
    order = get_db().execute(
        "SELECT * FROM orders WHERE id = ? AND user_id = ?", (order_id, g.user["id"])
    ).fetchone()
    if order is None:
        abort(404)  # same response for "missing" and "not yours"
    return order


@bp.route("/orders")
@login_required
def history():
    orders = get_db().execute(
        "SELECT * FROM orders WHERE user_id = ? ORDER BY id DESC", (g.user["id"],)).fetchall()
    return render_template("orders.html", orders=orders)


@bp.route("/orders/<int:order_id>")
@login_required
def confirmation(order_id):
    order = _get_own_order(order_id)
    items = get_db().execute("SELECT * FROM order_items WHERE order_id = ?", (order_id,)).fetchall()
    return render_template("order.html", order=order, items=items)
