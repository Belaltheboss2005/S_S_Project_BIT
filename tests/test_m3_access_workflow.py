"""M3 IDOR, privilege-boundary and workflow checks."""
import sqlite3

from helpers import Counter, full_login, make_app

t = Counter()
check = t.check


def raw(app, sql, args=()):
    with sqlite3.connect(app.db_path) as con:
        return con.execute(sql, args).fetchall()


app = make_app()
admin = full_login(app, "admin@secureshop.local", "Admin#12345")
user = full_login(app, "user@secureshop.local", "User#12345")

# Seed an order as user A, then verify user B cannot retrieve it.
user.post("/cart/add/1", data={"quantity": "1"})
user.post("/checkout")
order_id = raw(app, "SELECT id FROM orders WHERE user_id = 2")[0][0]
check("order owner can view their confirmation", user.get(f"/orders/{order_id}").status_code == 200)
check("another signed-in user gets 404 for that order", admin.get(f"/orders/{order_id}").status_code == 404)
check("logged-in user cannot open a nonexistent order", user.get("/orders/99999").status_code == 404)

# Public catalog IDs are intentionally not owner-scoped; cart mutations only touch this browser's session.
check("product detail IDs remain public", user.get("/product/1").status_code == 200)
user.post("/cart/add/2", data={"quantity": "1"})
user.post("/cart/update/2", data={"quantity": "2"})
with user.session_transaction() as state:
    check("cart update changes only this session's quantity", state.get("cart", {}).get("2") == 2)
user.post("/cart/remove/2")
user.post("/cart/remove/99999")
check("cart remove and arbitrary IDs cannot mutate product inventory",
      raw(app, "SELECT stock FROM products WHERE id=2")[0][0] == 30)

admin_id = 1
coupon_id = raw(app, "SELECT id FROM coupons WHERE code='WELCOME10'")[0][0]
non_admin_posts = [
    (f"/admin/users/{admin_id}", {"action": "add_credit", "amount": "1"}),
    ("/admin/products/1/edit", {"name": "changed", "price": "1", "stock": "1"}),
    ("/admin/products/1/toggle", {}),
    (f"/admin/coupons/{coupon_id}/toggle", {}),
    ("/admin/products/new", {"name": "unauthorized", "price": "1", "stock": "1"}),
    ("/admin/coupons", {"code": "UNAUTH", "percent": "10", "uses": "1"}),
]
for path, data in non_admin_posts:
    check(f"non-admin POST is denied: {path}", user.post(path, data=data).status_code == 403)
for path in ("/admin/", "/admin/users", "/admin/security-log"):
    check(f"non-admin GET is denied: {path}", user.get(path).status_code == 403)
check("denied admin access is recorded in the security log",
      raw(app, "SELECT COUNT(*) FROM security_events WHERE event='admin_access_denied' AND user_id=2")[0][0] >= 3)

check("admin gets 404 when toggling a missing product", admin.post("/admin/products/99999/toggle").status_code == 404)
check("admin gets 404 when toggling a missing coupon", admin.post("/admin/coupons/99999/toggle").status_code == 404)
check("admin gets 404 when editing a missing product", admin.get("/admin/products/99999/edit").status_code == 404)
check("admin gets 404 when updating a missing user", admin.post("/admin/users/99999", data={"action": "add_credit", "amount": "1"}).status_code == 404)

# A correct password creates only a pending MFA state, not access to the final routes.
app = make_app()
with app.app_context():
    from db import get_db
    get_db().execute("UPDATE users SET mfa_method='email' WHERE id=2")
    get_db().commit()
pending = app.test_client()
pending.post("/login", data={"email": "user@secureshop.local", "password": "User#12345"})
for path in ("/account/", "/checkout", "/orders", "/orders/1", "/admin/", "/admin/security-log"):
    check(f"password-only pending session cannot access {path}", pending.get(path).status_code == 302)
check("password-only state cannot start MFA setup to replace the saved factor",
      pending.post("/mfa/setup/start", data={"method": "email"}).status_code == 403)

t.finish()
