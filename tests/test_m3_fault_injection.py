"""M3 fault-injection tests for atomic checkout and recoverable mail failures."""
import sqlite3

from helpers import Counter, full_login, last_code, make_app

t = Counter()
check = t.check


def raw(app, sql, args=()):
    with sqlite3.connect(app.db_path) as con:
        return con.execute(sql, args).fetchall()


app = make_app()
raw(app, "UPDATE products SET price_cents=1000, stock=5 WHERE id=1")
raw(app, "UPDATE users SET credit_cents=10000, mfa_method='email' WHERE id=2")
client = full_login(app, "user@secureshop.local", "User#12345")
client.post("/cart/add/1", data={"quantity": "1"})
client.post("/cart/coupon", data={"code": "WELCOME10"})
with sqlite3.connect(app.db_path) as con:
    coupon_uses_before = con.execute(
        "SELECT uses_left FROM coupons WHERE code='WELCOME10'"
    ).fetchone()[0]
    con.execute(
        "CREATE TRIGGER fail_order_items BEFORE INSERT ON order_items "
        "BEGIN SELECT RAISE(ABORT, 'injected order_items failure'); END"
    )

try:
    client.post("/checkout")
    checkout_failed = False
except sqlite3.IntegrityError:
    checkout_failed = True
check("injected order-item failure is surfaced to the caller", checkout_failed)
check("checkout DB failure rolls back order, stock, credit and coupon use",
      raw(app, "SELECT COUNT(*) FROM orders")[0][0] == 0
      and raw(app, "SELECT stock FROM products WHERE id=1")[0][0] == 5
      and raw(app, "SELECT credit_cents FROM users WHERE id=2")[0][0] == 10000
      and raw(app, "SELECT uses_left FROM coupons WHERE code='WELCOME10'")[0][0]
      == coupon_uses_before
      and raw(app, "SELECT COUNT(*) FROM coupon_redemptions")[0][0] == 0)
with client.session_transaction() as state:
    check("failed checkout preserves the cart and coupon for retry",
          state.get("cart", {}).get("1") == 1 and state.get("coupon") == "WELCOME10")

app = make_app()
client = full_login(app, "user@secureshop.local", "User#12345")
client.post("/logout")
app.config["MAIL_FAIL"] = True
failed = client.post(
    "/login",
    data={"email": "user@secureshop.local", "password": "User#12345"},
    follow_redirects=True,
)
check("login mail failure leaves the user unauthenticated",
      failed.status_code == 200 and client.get("/account/").status_code == 302
      and raw(app, "SELECT COUNT(*) FROM sessions"
                   " WHERE user_id=2 AND revoked=0")[0][0] == 0)
check("failed login delivery discards its code and records the mail error",
      raw(app, "SELECT COUNT(*) FROM email_codes WHERE user_id=2 AND purpose='login'")[0][0] == 0
      and raw(app, "SELECT COUNT(*) FROM security_events WHERE event='mail_failed'")[0][0] == 1)

app.config["MAIL_FAIL"] = False
retry = client.post("/login", data={"email": "user@secureshop.local", "password": "User#12345"})
client.get("/mfa/")
client.post("/mfa/verify/email", data={"code": last_code(app, "user@secureshop.local")})
check("login can be retried and completed after mail is restored",
      retry.status_code == 302 and client.get("/account/").status_code == 200)

t.finish()
