"""
NAIVE / INSECURE SecureShop demo. DO NOT DEPLOY. DO NOT EXPOSE.

This is the deliberately defence-stripped twin of the real application in the
project root. It exists only so the team can show that each attack works before
showing that it fails in the secured app. Every bad choice below is intentional:
plaintext passwords, formatted SQL, raw HTML, client-controlled prices, an
unsigned uid cookie, no MFA, no CSRF, no rate limits, debug mode, etc.

Run:  python naive/app.py     (opens http://127.0.0.1:5001)
Real app: python app.py       (http://localhost:5000)
"""
import os
import sqlite3
import subprocess
import urllib.request

from flask import Flask, make_response, redirect, request, session

HERE = os.path.dirname(os.path.abspath(__file__))
DB = os.path.join(HERE, "instance", "naive.db")

app = Flask(__name__, static_folder="../static", static_url_path="/static")
app.secret_key = "naive-demo-secret"   # HARDCODED SECRET on purpose
app.debug = True                       # Werkzeug debugger exposed on purpose


def db():
    con = sqlite3.connect(DB)
    con.row_factory = sqlite3.Row
    return con


def init_db():
    os.makedirs(os.path.dirname(DB), exist_ok=True)
    con = db()
    with open(os.path.join(HERE, "schema.sql"), encoding="utf-8") as f:
        con.executescript(f.read())
    con.executemany(
        "INSERT INTO users (email, username, password, role, credit) VALUES (?, ?, ?, ?, ?)",
        [("admin@secureshop.local", "admin", "Admin#12345", "admin", 100000),
         ("user@secureshop.local", "demo_user", "User#12345", "user", 10000)],
    )
    con.executemany(
        "INSERT INTO products (name, description, price, stock) VALUES (?, ?, ?, ?)",
        [("Wireless Mouse", "Ergonomic mouse", 1999, 50),
         ("Mechanical Keyboard", "Tactile switches", 5999, 30),
         ("27-inch Monitor", "1440p IPS", 21999, 15)],
    )
    con.executemany(
        "INSERT INTO coupons (code, percent, uses) VALUES (?, ?, ?)",
        [("WELCOME10", 10, 1000), ("SAVE10", 10, 1000)],
    )
    con.commit()
    con.close()


def current_user():
    """Auth = whatever `uid` cookie the browser sends. No signature, no session."""
    uid = request.cookies.get("uid", "0")
    con = db()
    row = con.execute("SELECT * FROM users WHERE id = '%s'" % uid).fetchone()
    con.close()
    return row


def page(title, body):
    """No escaping anywhere: every value passed in is concatenated as raw HTML."""
    user = current_user()
    who = user["username"] if user else "guest"
    return """<!doctype html><html><head><meta charset="utf-8">
<title>%s</title><link rel="stylesheet" href="/static/style.css"></head><body>
<nav><a href="/">Shop</a> | <a href="/cart">Cart</a> | <a href="/orders">Orders</a> |
<a href="/admin">Admin</a> | <a href="/debug">Debug</a> | signed in as %s</nav>
<p style="background:#ffe0e0;padding:8px"><b>INTENTIONALLY VULNERABLE DEMO</b> - local use only.</p>
<h1>%s</h1>%s</body></html>""" % (title, who, title, body)


# ---------------------------------------------------------------- catalogue: SQLi + reflected/stored XSS
@app.route("/")
def index():
    q = request.args.get("q", "")
    con = db()
    rows = con.execute("SELECT * FROM products WHERE name LIKE '%%%s%%'" % q).fetchall()
    con.close()
    body = '<form method="get"><input name="q" value="%s"><button>Search</button></form>' % q
    body += "<p>Results for: %s</p>" % q
    for p in rows:
        body += ('<div><a href="/product/%d">%s</a> - $%.2f '
                 '<form style="display:inline" method="post" action="/cart/add/%d">'
                 '<input type="hidden" name="name" value="%s">'
                 '<input type="hidden" name="price" value="%d">'
                 '<input name="qty" value="1"><button>Add</button></form></div>'
                 % (p["id"], p["name"], p["price"] / 100, p["id"], p["name"], p["price"]))
    return page("SecureShop (naive)", body)


@app.route("/product/<int:pid>")
def product(pid):
    con = db()
    p = con.execute("SELECT * FROM products WHERE id = %d" % pid).fetchone()
    con.close()
    return page(p["name"] if p else "Missing",
                "<p>%s</p><p>$%.2f</p>" % (p["description"], p["price"] / 100) if p else "No such product")


# ---------------------------------------------------------------- auth: SQLi bypass, plaintext, no MFA
@app.route("/register", methods=["GET", "POST"])
def register():
    if request.method == "POST":
        email = request.form.get("email", "")
        username = request.form.get("username", "")
        password = request.form.get("password", "")
        con = db()
        con.execute("INSERT INTO users (email, username, password) VALUES ('%s','%s','%s')"
                    % (email, username, password))
        con.commit()
        con.close()
        return redirect("/login")   # no email confirmation, no second factor
    return page("Register", '<form method="post"><input name="email"><input name="username">'
                            '<input name="password" type="password"><button>Create</button></form>')


@app.route("/login", methods=["GET", "POST"])
def login():
    if request.method == "POST":
        email = request.form.get("email", "")
        password = request.form.get("password", "")
        con = db()
        row = con.execute("SELECT * FROM users WHERE email='%s' AND password='%s'"
                          % (email, password)).fetchone()
        con.close()
        if row:
            resp = make_response(redirect("/"))
            resp.set_cookie("uid", str(row["id"]))   # unsigned, editable cookie
            return resp
        return page("Login", "<p>Wrong credentials. Try email: admin@secureshop.local' --</p>" + LOGIN_FORM)
    return page("Login", LOGIN_FORM)


LOGIN_FORM = ('<form method="post"><input name="email"><input name="password" type="password">'
              '<button>Log in</button></form>')


@app.route("/logout")
def logout():
    resp = make_response(redirect("/"))
    resp.delete_cookie("uid")
    session.clear()
    return resp


# ---------------------------------------------------------------- cart: client-controlled price and qty
@app.route("/cart/add/<int:pid>", methods=["POST"])
def cart_add(pid):
    cart = session.get("cart", {})
    name = request.form.get("name", "item")
    price = int(request.form.get("price", "0"))     # hidden form field, attacker controlled
    qty = int(request.form.get("qty", "1"))         # negative and huge values accepted
    cart[str(pid)] = {"name": name, "price": price, "qty": qty}
    session["cart"] = cart
    return redirect("/cart")


@app.route("/cart/remove/<int:pid>", methods=["POST"])
def cart_remove(pid):
    session.get("cart", {}).pop(str(pid), None)
    session.modified = True
    return redirect("/cart")


@app.route("/cart")
def cart():
    cart = session.get("cart", {})
    coupons = session.get("coupons", [])
    total = sum(i["price"] * i["qty"] for i in cart.values())
    for code in coupons:                              # unlimited stacking
        total -= total * 10 // 100
    body = "<ul>"
    for pid, i in cart.items():
        body += ('<li>%s x %d = $%.2f <form style="display:inline" method="post" action="/cart/remove/%s">'
                 '<button>Remove</button></form></li>' % (i["name"], i["qty"], i["price"] * i["qty"] / 100, pid))
    body += "</ul><p>Total: $%.2f</p>" % (total / 100)
    body += ('<form method="post" action="/coupon/apply"><input name="codes" placeholder="WELCOME10,SAVE10">'
             '<button>Apply coupons</button></form>')
    body += '<form method="post" action="/checkout"><input type="hidden" name="total" value="%d">' % total
    body += '<button>Checkout</button></form>'
    return page("Cart", body)


@app.route("/coupon/apply", methods=["POST"])
def coupon_apply():
    session["coupons"] = [c.strip() for c in request.form.get("codes", "").split(",") if c.strip()]
    return redirect("/cart")


# ---------------------------------------------------------------- checkout: client total, no transaction
@app.route("/checkout", methods=["POST"])
def checkout():
    user = current_user()
    total = int(request.form.get("total", "0"))       # the browser dictates the amount
    items = repr(session.get("cart", {}))
    con = db()
    con.execute("INSERT INTO orders (user_id, total, items) VALUES ('%s','%d','%s')"
                % (user["id"] if user else 0, total, items))
    con.commit()                                      # no BEGIN IMMEDIATE, no stock/credit check
    con.close()
    session.pop("cart", None)
    return redirect("/orders")


# ---------------------------------------------------------------- orders: IDOR on every order route
@app.route("/orders")
def orders():
    con = db()
    rows = con.execute("SELECT * FROM orders").fetchall()   # all users' orders
    con.close()
    body = "".join('<li><a href="/order/%d">Order %d</a> - user %s - $%.2f</li>'
                   % (o["id"], o["id"], o["user_id"], o["total"] / 100) for o in rows)
    return page("Orders", "<ul>%s</ul>" % body)


@app.route("/order/<int:oid>")
def order(oid):
    con = db()
    o = con.execute("SELECT * FROM orders WHERE id = %d" % oid).fetchone()
    con.close()
    return page("Order %d" % oid, "<pre>%s</pre>" % (o["items"],) if o else "No such order")


# ---------------------------------------------------------------- admin: no identity proof, no audit log
@app.route("/admin", methods=["GET", "POST"])
def admin():
    me = current_user()
    if not me or me["role"] != "admin":
        return page("Admin", "<p>Not admin. Change your uid cookie to 1.</p>")
    con = db()
    if request.method == "POST":
        action = request.form.get("action")
        uid = request.form.get("uid", "")
        if action == "reset":
            con.execute("UPDATE users SET password='%s' WHERE id='%s'"
                        % (request.form.get("password", ""), uid))   # help-desk social engineering
        elif action == "credit":
            amount = int(request.form.get("amount", "0"))
            con.execute("UPDATE users SET credit=credit+%d WHERE id='%s'" % (amount, uid))
        elif action == "product":
            con.execute("INSERT INTO products (name, description, price, stock) VALUES ('%s','%s',%d,%d)"
                        % (request.form.get("name", ""), request.form.get("description", ""),
                           int(request.form.get("price", "0")), int(request.form.get("stock", "0"))))
        con.commit()
    users = con.execute("SELECT * FROM users").fetchall()
    con.close()
    rows = "".join("<li>%s (%s) credit $%.2f</li>" % (u["email"], u["role"], u["credit"] / 100) for u in users)
    return page("Admin", "<ul>%s</ul>" % rows + """
<form method="post"><input name="uid" placeholder="user id"><input name="password" placeholder="new password">
<button name="action" value="reset">Reset password (no verification)</button></form>
<form method="post"><input name="uid" placeholder="user id"><input name="amount" placeholder="amount in cents">
<button name="action" value="credit">Add credit</button></form>
<form method="post"><input name="name" placeholder="product name"><input name="description">
<input name="price"><input name="stock"><button name="action" value="product">Add product</button></form>""")


# ---------------------------------------------------------------- misconfiguration / injection demos
@app.route("/debug")
def debug():
    con = db()
    rows = con.execute("SELECT email, password, role FROM users").fetchall()
    con.close()
    return page("Debug", "<p>SECRET_KEY = %s</p><pre>%s</pre>"
                % (app.secret_key, "\n".join("%s | %s | %s" % tuple(r) for r in rows)))


@app.route("/exec")
def exec_cmd():
    cmd = request.args.get("cmd", "echo hello")
    out = subprocess.check_output(cmd, shell=True, stderr=subprocess.STDOUT)
    return page("exec", "<pre>%s</pre>" % out.decode("utf-8", "replace"))


@app.route("/download")
def download():
    path = request.args.get("path", "app.py")
    with open(os.path.join(HERE, path), encoding="utf-8", errors="replace") as f:
        return page("download", "<pre>%s</pre>" % f.read())


@app.route("/fetch")
def fetch():
    url = request.args.get("url", "http://127.0.0.1:5000/")
    with urllib.request.urlopen(url, timeout=3) as r:
        data = r.read(500).decode("utf-8", "replace")
    return page("fetch", "<pre>%s</pre>" % data)


if __name__ == "__main__":
    init_db()
    app.run(host="127.0.0.1", port=5001, debug=True)
