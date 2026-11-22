"""M3 admin mutation attribution and read-only security log tests."""
import json
import sqlite3
import time

from helpers import Counter, full_login, make_app

t = Counter()
check = t.check


def raw(app, sql, args=()):
    with sqlite3.connect(app.db_path) as con:
        return con.execute(sql, args).fetchall()


app = make_app()
admin = full_login(app, "admin@secureshop.local", "Admin#12345")
user_id = 2

admin.post(f"/admin/users/{user_id}", data={"action": "set_role", "role": "admin"})
admin.post(f"/admin/users/{user_id}", data={"action": "set_role", "role": "user"})
admin.post(f"/admin/users/{user_id}", data={"action": "toggle_active"})
admin.post(f"/admin/users/{user_id}", data={"action": "toggle_active"})
admin.post(f"/admin/users/{user_id}", data={"action": "add_credit", "amount": "5.25"})

admin.post("/admin/products/new", data={
    "name": "Audit Product", "description": "First value", "category": "test",
    "price": "12.00", "stock": "5",
})
product_id = raw(app, "SELECT id FROM products WHERE name='Audit Product'")[0][0]
admin.post(f"/admin/products/{product_id}/edit", data={
    "name": "Audit Product", "description": "Updated value", "category": "test",
    "price": "13.50", "stock": "4",
})
admin.post(f"/admin/products/{product_id}/toggle")

admin.post("/admin/coupons", data={"code": "AUDIT20", "percent": "20", "uses": "3"})
coupon_id = raw(app, "SELECT id FROM coupons WHERE code='AUDIT20'")[0][0]
admin.post(f"/admin/coupons/{coupon_id}/toggle")

rows = raw(app, "SELECT action, object_type, object_id, actor_user_id, ip, before_json, after_json"
                " FROM admin_audit_events ORDER BY id")
actions = {row[0] for row in rows}
expected = {
    "UPDATE_USER_ROLE", "TOGGLE_USER_ACTIVE", "ADD_USER_CREDIT",
    "CREATE_PRODUCT", "UPDATE_PRODUCT", "TOGGLE_PRODUCT_ACTIVE",
    "CREATE_COUPON", "TOGGLE_COUPON_ACTIVE",
}
check("all successful admin mutation types are recorded", expected <= actions)
check("audit entries include actor, target and client IP",
      all(row[3] == 1 and row[1] and row[2] and row[4] == "127.0.0.1" for row in rows))
product_update = next(row for row in rows if row[0] == "UPDATE_PRODUCT")
check("product audit record preserves before and after values",
      json.loads(product_update[5])["price_cents"] == 1200
      and json.loads(product_update[6])["price_cents"] == 1350)

page = admin.get("/admin/security-log")
check("admin security log renders both event sources and required columns",
      page.status_code == 200 and b"Security log" in page.data and b"IP address" in page.data
      and b"UPDATE_PRODUCT" in page.data)
filtered = admin.get("/admin/security-log?event=UPDATE_PRODUCT")
check("event filter returns only the selected action in the result rows",
      filtered.data.count(b"UPDATE_PRODUCT") == 4 and filtered.data.count(b"CREATE_PRODUCT") == 2)

with sqlite3.connect(app.db_path) as con:
    con.executemany(
        "INSERT INTO security_events (ts, event, user_id, ip, detail) VALUES (?, 'login_failed', NULL, ?, '')",
        [(int(time.time()) - 30, "203.0.113.8") for _ in range(6)],
    )
alert_page = admin.get("/admin/security-log")
check("six failed logins from one IP in five minutes raise a visible alert",
      b"Repeated failed sign-ins" in alert_page.data and b"203.0.113.8" in alert_page.data
      and b"6 attempts" in alert_page.data)

with sqlite3.connect(app.db_path) as con:
    try:
        con.execute("UPDATE admin_audit_events SET action='ALTERED' WHERE id=1")
        update_blocked = False
    except sqlite3.IntegrityError:
        update_blocked = True
    try:
        con.execute("DELETE FROM admin_audit_events WHERE id=1")
        delete_blocked = False
    except sqlite3.IntegrityError:
        delete_blocked = True
check("audit records cannot be updated or deleted", update_blocked and delete_blocked)

t.finish()
