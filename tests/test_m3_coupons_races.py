"""M3 coupon policy and concurrent checkout regression tests."""
import sqlite3
from concurrent.futures import ThreadPoolExecutor

from helpers import Counter, full_login, make_app
import db as dbmod

t = Counter()
check = t.check


def raw(app, sql, args=()):
    with sqlite3.connect(app.db_path) as con:
        return con.execute(sql, args).fetchall()


def add_coupon(app, code, percent=10, uses=1):
    raw(app, "INSERT INTO coupons (code, percent, uses_left) VALUES (?, ?, ?)",
        (code, percent, uses))


# One coupon is stored in the session; applying another replaces rather than stacks it.
app = make_app()
client = full_login(app, "user@secureshop.local", "User#12345")
add_coupon(app, "HALF", 50, 5)
add_coupon(app, "FORTY", 40, 5)
add_coupon(app, "MAXDISC", 90, 5)
client.post("/cart/add/1", data={"quantity": "1"})
alternating_totals = []
for code in ("HALF", "FORTY", "HALF", "FORTY", "HALF", "FORTY"):
    client.post("/cart/coupon", data={"code": code})
    page = client.get("/cart/").data
    alternating_totals.append(b"$10.00" in page if code == "HALF" else b"$12.00" in page)
check("six A/B switches replace rather than accumulate discounts", all(alternating_totals))
with client.session_transaction() as state:
    check("only one coupon code is retained in the session", state.get("coupon") == "FORTY")
client.post("/cart/coupon", data={"code": "MAXDISC"})
check("discount cap leaves at least ten percent of subtotal payable",
      b"$2.00" in client.get("/cart/").data)

# A coupon configured for one global use cannot be redeemed a second time.
app = make_app()
client = full_login(app, "user@secureshop.local", "User#12345")
add_coupon(app, "ONCEONLY", 10, 1)
client.post("/cart/add/1", data={"quantity": "1"})
client.post("/cart/coupon", data={"code": "ONCEONLY"})
first = client.post("/checkout", follow_redirects=True)
check("first single-use coupon checkout succeeds", b"confirmed" in first.data)
check("single-use allowance is consumed", raw(app, "SELECT uses_left FROM coupons WHERE code='ONCEONLY'")[0][0] == 0)
client.post("/cart/add/1", data={"quantity": "1"})
second = client.post("/cart/coupon", data={"code": "ONCEONLY"}, follow_redirects=True)
check("second single-use attempt is rejected", b"invalid, expired, or already used" in second.data)

# Multi-use WELCOME10 still has a one-redemption-per-account policy.
app = make_app()
client = full_login(app, "user@secureshop.local", "User#12345")
client.post("/cart/add/1", data={"quantity": "1"})
client.post("/cart/coupon", data={"code": "WELCOME10"})
client.post("/checkout")
client.post("/cart/add/1", data={"quantity": "1"})
second = client.post("/cart/coupon", data={"code": "WELCOME10"}, follow_redirects=True)
check("WELCOME10 cannot be redeemed twice by the same account",
      b"already used by this account" in second.data)
check("per-user redemption is linked to the committed order",
      raw(app, "SELECT COUNT(*) FROM coupon_redemptions r JOIN coupons c ON c.id=r.coupon_id"
               " WHERE c.code='WELCOME10' AND r.user_id=2")[0][0] == 1)

# Existing coupon-bearing orders are backfilled during additive schema migration.
app = make_app()
raw(app, "INSERT INTO orders (user_id, subtotal_cents, discount_cents, total_cents, coupon_code)"
         " VALUES (2, 1999, 200, 1799, 'WELCOME10')")
with sqlite3.connect(app.db_path) as con:
    con.execute("DROP TABLE coupon_redemptions")
with app.app_context():
    dbmod.migrate_auth_schema()
check("migration backfills previously completed coupon redemptions",
      raw(app, "SELECT COUNT(*) FROM coupon_redemptions WHERE user_id=2")[0][0] == 1)

# Invalid-code attempts are recorded and throttled per IP.
app = make_app()
client = app.test_client()
for _ in range(10):
    client.post("/cart/coupon", data={"code": "NOT-A-COUPON"})
client.post("/cart/coupon", data={"code": "WELCOME10"})
check("coupon guessing throttle activates after ten invalid attempts",
      raw(app, "SELECT COUNT(*) FROM security_events WHERE event='coupon_throttled'")[0][0] == 1)
with client.session_transaction() as state:
    check("throttled request cannot apply a valid coupon", state.get("coupon") is None)

# Ten simultaneous checkouts competing for one item and insufficient total credit can commit once only.
app = make_app()
raw(app, "UPDATE products SET price_cents=8000, stock=1 WHERE id=1")
raw(app, "UPDATE users SET credit_cents=10000, mfa_method='email' WHERE id=2")
clients = [full_login(app, "user@secureshop.local", "User#12345") for _ in range(10)]
for client in clients:
    client.post("/cart/add/1", data={"quantity": "1"})
with ThreadPoolExecutor(max_workers=10) as pool:
    responses = list(pool.map(lambda c: c.post("/checkout", follow_redirects=True), clients))
check("all concurrent checkout requests receive an HTTP response",
      all(response.status_code == 200 for response in responses))
check("only one order commits for one unit of stock", raw(app, "SELECT COUNT(*) FROM orders")[0][0] == 1)
check("concurrent checkout leaves nonnegative balance and stock",
      raw(app, "SELECT credit_cents >= 0 FROM users WHERE id=2")[0][0] == 1
      and raw(app, "SELECT stock FROM products WHERE id=1")[0][0] == 0)

# When stock is sufficient but credit covers one order only, the balance condition permits one commit.
app = make_app()
raw(app, "UPDATE products SET price_cents=8000, stock=10 WHERE id=1")
raw(app, "UPDATE users SET credit_cents=8000, mfa_method='email' WHERE id=2")
clients = [full_login(app, "user@secureshop.local", "User#12345") for _ in range(10)]
for client in clients:
    client.post("/cart/add/1", data={"quantity": "1"})
with ThreadPoolExecutor(max_workers=10) as pool:
    responses = list(pool.map(lambda c: c.post("/checkout", follow_redirects=True), clients))
check("credit race requests all finish and exactly one order commits",
      all(response.status_code == 200 for response in responses)
      and raw(app, "SELECT COUNT(*) FROM orders")[0][0] == 1)
check("credit race leaves zero balance and positive stock",
      raw(app, "SELECT credit_cents FROM users WHERE id=2")[0][0] == 0
      and raw(app, "SELECT stock FROM products WHERE id=1")[0][0] == 9)

# Coupon use is reserved atomically with order creation too.
app = make_app()
raw(app, "UPDATE products SET price_cents=1000, stock=10 WHERE id=1")
raw(app, "UPDATE users SET credit_cents=100000, mfa_method='email' WHERE id=2")
add_coupon(app, "RACEONCE", 10, 1)
clients = [full_login(app, "user@secureshop.local", "User#12345") for _ in range(10)]
for client in clients:
    client.post("/cart/add/1", data={"quantity": "1"})
    client.post("/cart/coupon", data={"code": "RACEONCE"})
with ThreadPoolExecutor(max_workers=10) as pool:
    responses = list(pool.map(lambda c: c.post("/checkout", follow_redirects=True), clients))
check("only one concurrent order consumes a single-use coupon",
      raw(app, "SELECT COUNT(*) FROM orders")[0][0] == 1
      and raw(app, "SELECT uses_left FROM coupons WHERE code='RACEONCE'")[0][0] == 0)
check("coupon race keeps stock and credit consistent",
      raw(app, "SELECT stock FROM products WHERE id=1")[0][0] == 9
      and raw(app, "SELECT credit_cents FROM users WHERE id=2")[0][0] == 99100)

t.finish()
