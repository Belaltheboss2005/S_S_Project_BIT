import os, re, sys, tempfile
sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), ".."))
os.chdir(os.path.join(os.path.dirname(os.path.abspath(__file__)), ".."))
from app import create_app
import db as dbmod
from helpers import full_login

tmp = tempfile.mkdtemp()
app = create_app({"DATABASE": os.path.join(tmp, "t.db"), "TESTING": True})
with app.app_context():
    dbmod.init_db()

ok = fail = 0
def check(name, cond):
    global ok, fail
    if cond: ok += 1; print("PASS", name)
    else: fail += 1; print("FAIL", name)

c = app.test_client()
check("home 200", c.get("/").status_code == 200)
check("search", b"Mouse" in c.get("/?q=mouse").data and b"Keyboard" not in c.get("/?q=mouse").data)
check("sqli-ish search harmless", c.get("/?q=' OR 1=1 --").status_code == 200)
check("category filter", b"Headphones" in c.get("/?category=audio").data)
check("product detail", b"Wireless Mouse" in c.get("/product/1").data)
check("product 404", c.get("/product/9999").status_code == 404)

# register -> MFA setup (the emailed code is the email confirmation; no separate link)
from helpers import last_code
r = c.post("/register", data={"email": "a@b.co", "username": "alice", "password": "Pass-phrase-4821"})
check("register goes straight to two-step setup", r.status_code == 302 and "/mfa" in r.headers["Location"])
check("no session yet: unconfirmed account cannot use the site", c.get("/orders").status_code == 302)
check("setup page offers email and passkey", b"Email code" in c.get("/mfa/").data and b"Passkey" in c.get("/mfa/").data)
c.post("/mfa/setup/start", data={"method": "email"})
check("the setup code is emailed to the new address", app.extensions["outbox"][-1]["to"] == "a@b.co")
c.post("/mfa/setup/confirm", data={"code": last_code(app, "a@b.co")})
check("email code confirms the address and logs the user in", c.get("/orders").status_code == 200)
# Registering a taken address must not reveal that it is taken (anti-enumeration): the visitor
# sees the normal next step, but no account is created and nobody gets logged in.
dup = app.test_client()
r = dup.post("/register", data={"email": "a@b.co", "username": "x1x", "password": "Pass-phrase-4821"})
check("duplicate email: same response as a new sign-up, no 'already registered'",
      r.status_code == 302 and "/mfa" in r.headers["Location"] and b"already registered" not in dup.get("/mfa/").data)
check("duplicate email: still only one account", dup.get("/orders").status_code == 302)

# cart
c.post("/cart/add/1", data={"quantity": "2"})
c.post("/cart/add/2", data={"quantity": "1"})
check("cart shows items", b"Wireless Mouse" in c.get("/cart/").data)
check("bad qty rejected", b"whole number" in c.post("/cart/add/1", data={"quantity": "-5"}, follow_redirects=True).data)
c.post("/cart/update/1", data={"quantity": "3"})
check("update qty", b'value="3"' in c.get("/cart/").data)
c.post("/cart/remove/2")
check("remove", b"Mechanical Keyboard" not in c.get("/cart/").data)

# coupon + checkout (3 x 19.99 = 59.97, 10% = 5.99 -> 53.98)
c.post("/cart/coupon", data={"code": "welcome10"})
check("coupon applied", b"WELCOME10" in c.get("/cart/").data)
check("bad coupon", b"invalid" in c.post("/cart/coupon", data={"code": "NOPE"}, follow_redirects=True).data)
r = c.post("/checkout", follow_redirects=True)
check("order confirmation", b"confirmed" in r.data and b"$53.98" in r.data)
with app.app_context():
    u = dbmod.get_db().execute("SELECT credit_cents FROM users WHERE email='a@b.co'").fetchone()
    s = dbmod.get_db().execute("SELECT stock FROM products WHERE id=1").fetchone()
    check("credit deducted", u["credit_cents"] == 10000 - 5398)
    check("stock decremented", s["stock"] == 47)
check("history lists order", b"#1" in c.get("/orders").data)
check("account page", b"a@b.co" in c.get("/account/").data)
c.post("/account/", data={"action": "profile", "username": "alice2", "full_name": "Alice", "address": "Cairo"})
check("profile update", b"alice2" in c.get("/account/").data)
check("empty cart checkout blocked", c.post("/checkout", follow_redirects=True).status_code == 200 and b"empty" in c.get("/checkout", follow_redirects=True).data)

# access control
check("user blocked from admin", c.get("/admin/").status_code == 403)
c2 = app.test_client()
check("anon redirected from orders", c2.get("/orders").status_code == 302)
check("anon redirected from admin", c2.get("/admin/").status_code == 302)
# other user's order
full_login(app, "user@secureshop.local", "User#12345", client=c2)
check("cannot view other user's order", c2.get("/orders/1").status_code == 404)

# newsletter
r = c2.post("/newsletter", data={"email": "news@x.io"})
code = re.search(r"NEWS-[0-9A-F]{32}", r.get_data(as_text=True))
check("newsletter issues coupon", code is not None)
check("newsletter dedupes", b"already subscribed" in c2.post("/newsletter", data={"email": "news@x.io"}).data)

# admin
c3 = app.test_client()
full_login(app, "admin@secureshop.local", "Admin#12345", client=c3)
for p in ["/admin/", "/admin/users", "/admin/products", "/admin/coupons", "/admin/products/new", "/admin/products/1/edit"]:
    check(f"admin {p}", c3.get(p).status_code == 200)
c3.post("/admin/products/new", data={"name": "Test Item", "description": "d", "category": "x", "price": "9.99", "stock": "5"})
check("admin create product", b"Test Item" in c3.get("/admin/products").data)
c3.post("/admin/coupons", data={"code": "SAVE20", "percent": "20", "uses": "5"})
check("admin create coupon", b"SAVE20" in c3.get("/admin/coupons").data)
c3.post("/admin/users/2", data={"action": "add_credit", "amount": "5"})
check("admin add credit", b"$105.00" in c3.get("/admin/users").data)

# XSS autoescape
c3.post("/admin/products/new", data={"name": "<script>alert(1)</script>", "price": "1", "stock": "1"})
check("output escaped", b"<script>alert(1)</script>" not in c.get("/").data)

# logout
check("logout", c.post("/logout", follow_redirects=True).status_code == 200 and c.get("/orders").status_code == 302)
check("404 page", c.get("/nope").status_code == 404)
print(f"\n{ok} passed, {fail} failed")
sys.exit(1 if fail else 0)
