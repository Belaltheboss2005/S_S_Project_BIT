"""M3 checkout burst detection and security-log alert tests."""
import sqlite3

from helpers import Counter, full_login, make_app

t = Counter()
check = t.check


def raw(app, sql, args=()):
    with sqlite3.connect(app.db_path) as con:
        return con.execute(sql, args).fetchall()


app = make_app(CHECKOUT_USER_MAX_REQUESTS=2, CHECKOUT_IP_MAX_REQUESTS=30)
raw(app, "UPDATE products SET price_cents=1000, stock=10 WHERE id=1")
raw(app, "UPDATE users SET credit_cents=100000, mfa_method='email' WHERE id=2")
clients = [full_login(app, "user@secureshop.local", "User#12345") for _ in range(3)]
for client in clients:
    client.post("/cart/add/1", data={"quantity": "1"})
responses = [client.post("/checkout", follow_redirects=True) for client in clients]
check("account checkout burst receives clear responses",
      all(response.status_code == 200 for response in responses)
      and b"Too many checkout attempts" in responses[-1].data)
check("account burst threshold prevents the third order",
      raw(app, "SELECT COUNT(*) FROM orders")[0][0] == 2)
check("blocked account burst is logged with reason and IP",
      raw(app, "SELECT detail, ip FROM security_events"
               " WHERE event='checkout_burst_suspected'")[0] == ("account_burst", "127.0.0.1"))
check("burst rejection leaves stock and credit nonnegative",
      raw(app, "SELECT stock FROM products WHERE id=1")[0][0] == 8
      and raw(app, "SELECT credit_cents FROM users WHERE id=2")[0][0] == 98000)

admin = full_login(app, "admin@secureshop.local", "Admin#12345")
page = admin.get("/admin/security-log")
check("admins see checkout burst alerts in the security log",
      page.status_code == 200 and b"Checkout bursts" in page.data
      and b"127.0.0.1" in page.data and b"account_burst" in page.data)
filtered = admin.get("/admin/security-log?event=checkout_burst_suspected")
check("security log filters checkout burst events",
      b"<code>checkout_burst_suspected</code>" in filtered.data
      and b"<code>checkout_attempt</code>" not in filtered.data)

app = make_app(CHECKOUT_USER_MAX_REQUESTS=20, CHECKOUT_IP_MAX_REQUESTS=2)
raw(app, "UPDATE products SET price_cents=1000, stock=10 WHERE id=1")
raw(app, "UPDATE users SET credit_cents=100000, mfa_method='email' WHERE id IN (1, 2)")
clients = [
    full_login(app, "user@secureshop.local", "User#12345"),
    full_login(app, "admin@secureshop.local", "Admin#12345"),
    full_login(app, "user@secureshop.local", "User#12345"),
]
for client in clients:
    client.post("/cart/add/1", data={"quantity": "1"})
responses = [client.post("/checkout", follow_redirects=True) for client in clients]
check("shared-IP checkout rate limit prevents additional orders",
      all(response.status_code == 200 for response in responses)
      and b"Too many checkout attempts" in responses[-1].data
      and raw(app, "SELECT COUNT(*) FROM orders")[0][0] == 2)
check("shared-IP rate event is recorded",
      raw(app, "SELECT detail FROM security_events"
               " WHERE event='checkout_burst_suspected'")[0][0] == "ip_rate")

t.finish()
