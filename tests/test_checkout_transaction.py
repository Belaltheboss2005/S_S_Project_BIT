import os
import sqlite3
import sys
from unittest.mock import patch

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from helpers import full_login, make_app

import commerce.orders as orders
import db as dbmod


app = make_app()
client = full_login(app, "user@secureshop.local", "User#12345")
client.post("/cart/add/1", data={"quantity": "1"})

original_cart_lines = orders.cart_lines
changed_price = False


def cart_lines_with_concurrent_price_change():
    global changed_price
    result = original_cart_lines()
    if not changed_price:
        changed_price = True
        with sqlite3.connect(app.db_path) as connection:
            connection.execute("UPDATE products SET price_cents = 4999 WHERE id = 1")
    return result


with patch.object(orders, "cart_lines", cart_lines_with_concurrent_price_change):
    response = client.post("/checkout", follow_redirects=True)

assert response.status_code == 200
with app.app_context():
    db = dbmod.get_db()
    order = db.execute("SELECT * FROM orders").fetchone()
    item = db.execute("SELECT * FROM order_items").fetchone()
    user = db.execute(
        "SELECT credit_cents FROM users WHERE email = ?",
        ("user@secureshop.local",),
    ).fetchone()
    assert order["subtotal_cents"] == 4999
    assert order["total_cents"] == 4999
    assert item["price_cents"] == 4999
    assert user["credit_cents"] == 5001

print("PASS checkout uses product price re-read inside transaction")
