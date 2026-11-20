"""SQL injection and XSS defences: static code scan + live attack payloads.
Run: python tests/test_injection_xss.py"""
import ast
import glob
import os
import re
import sqlite3

import helpers
from helpers import ROOT, Counter, full_login, make_app

t = Counter()
check = t.check


def python_sources():
    """Secure application sources only; never scan tests/ or the vulnerable naive/ demo."""
    skip = {"tests", "naive", "__pycache__", "venv", ".venv"}
    for path in glob.glob(os.path.join(ROOT, "**", "*.py"), recursive=True):
        rel = os.path.relpath(path, ROOT).replace("\\", "/")
        if not skip.intersection(rel.split("/")):
            yield path


# ======================================================================== SQL INJECTION: static
flagged, dynamic = [], []
for path in python_sources():
    tree = ast.parse(open(path, encoding="utf-8").read())
    for node in ast.walk(tree):
        if isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute) \
                and node.func.attr in ("execute", "executemany", "executescript") and node.args:
            q = node.args[0]
            bad = isinstance(q, ast.JoinedStr) or isinstance(q, ast.BinOp) or (
                isinstance(q, ast.Call) and isinstance(q.func, ast.Attribute) and q.func.attr == "format")
            if bad:
                flagged.append(f"{os.path.basename(path)}:{node.lineno}")
        # dynamic query fragments: `sql += ...` may only ever append constant strings
        if isinstance(node, ast.AugAssign) and isinstance(node.target, ast.Name) and node.target.id == "sql":
            if not isinstance(node.value, ast.Constant):
                dynamic.append(f"{os.path.basename(path)}:{node.lineno}")
check("no execute() call builds SQL with f-strings, %, + or .format", not flagged)
if flagged:
    print("   flagged:", flagged)
check("dynamic `sql +=` fragments are string constants only", not dynamic)

# ======================================================================== SQL INJECTION: live
app = make_app()
c = app.test_client()
PAYLOADS = ["' OR '1'='1", "' OR 1=1 --", "'; DROP TABLE users; --", "\" OR \"\"=\"",
            "' UNION SELECT id, email, password_hash, 1, 1, 1, 1 FROM users --", "1; SELECT 1", "\\", "%", "_", "%' --"]
survived = True
for p in PAYLOADS:
    for url in ("/?q=", "/?category="):
        r = c.get(url + p)
        survived &= r.status_code == 200
check("search/filter survive every SQLi payload without a server error", survived)
r = c.get("/?q=' UNION SELECT id, email, password_hash, 1, 1, 1, 1 FROM users --")
check("UNION payload leaks nothing", b"pbkdf2" not in r.data and b"scrypt" not in r.data and b"admin@secureshop" not in r.data)
check("'%' searches literally (no wildcard match-all)", b"Wireless Mouse" not in c.get("/?q=%25").data)
check("'_' searches literally", b"Wireless Mouse" not in c.get("/?q=_").data)
check("normal search still works", b"Wireless Mouse" in c.get("/?q=wireless").data)

for p in ["' OR '1'='1' --", "admin@secureshop.local' --", "' OR 1=1 --@x.co"]:
    r = app.test_client().post("/login", data={"email": p, "password": p})
    check(f"login bypass payload fails: {p[:28]}", r.status_code == 200 and b"Incorrect" in r.data)
r = app.test_client().post("/login", data={"email": "admin@secureshop.local", "password": "' OR '1'='1"})
check("password-field SQLi fails", b"Incorrect" in r.data)

for url, data in [("/register", {"email": "a'; DROP TABLE users;--@x.co", "username": "x'--", "password": "pass1234'"}),
                  ("/newsletter", {"email": "x'); DROP TABLE coupons;--@x.co"}),
                  ("/cart/coupon", {"code": "' OR 1=1 --"})]:
    check(f"{url} handles SQLi input without a 500", app.test_client().post(url, data=data).status_code in (200, 302))
check("product id must be an integer (path SQLi becomes 404)", c.get("/product/1%20OR%201=1").status_code == 404 and c.get("/product/1'").status_code == 404)

user = full_login(app, "user@secureshop.local", "User#12345")
r = user.post("/cart/add/1", data={"quantity": "1' OR '1'='1"}, follow_redirects=True)
check("quantity SQLi payload rejected by validation", b"whole number" in r.data)
check("string quantity never reaches the DB", user.post("/cart/add/1", data={"quantity": "1; DROP TABLE orders"}, follow_redirects=True).status_code == 200)
admin = full_login(app, "admin@secureshop.local", "Admin#12345")
admin.post("/admin/products/new", data={"name": "x'); DROP TABLE products;--", "description": "d", "category": "c'--", "price": "1", "stock": "1"})
admin.post("/admin/coupons", data={"code": "X'); DROP TABLE coupons;--", "percent": "5", "uses": "1"})
check("admin forms handle SQLi payloads", admin.get("/admin/products").status_code == 200 and admin.get("/admin/coupons").status_code == 200)
con = sqlite3.connect(app.db_path)
tables = {r[0] for r in con.execute("SELECT name FROM sqlite_master WHERE type='table'")}
users = con.execute("SELECT COUNT(*) FROM users").fetchone()[0]
check("all tables still exist after the whole barrage", {"users", "products", "orders", "coupons", "sessions"} <= tables)
check("no user rows were destroyed or injected", users >= 2)
stored = con.execute("SELECT name FROM products WHERE name LIKE 'x%DROP%'").fetchall()
check("payloads were stored as plain text (parameter binding)", len(stored) == 1)
con.close()

# ======================================================================== XSS: static
bad = []
for path in glob.glob(os.path.join(ROOT, "templates", "**", "*.html"), recursive=True):
    html = open(path, encoding="utf-8").read()
    name = os.path.relpath(path, ROOT)
    if re.search(r"\|\s*safe|Markup\(|autoescape\s+false", html): bad.append((name, "disables escaping"))
    if re.search(r"<script(?![^>]*\bsrc=)", html): bad.append((name, "inline script"))
    if re.search(r"\son\w+\s*=", html): bad.append((name, "inline event handler"))
    if re.search(r"\sstyle\s*=", html): bad.append((name, "inline style"))
    if re.search(r"(href|src|action)\s*=\s*\"\s*javascript:", html, re.I): bad.append((name, "javascript: URL"))
check("templates: no |safe, inline scripts/handlers/styles or javascript: URLs", not bad)
if bad:
    print("   ", bad)
for path in python_sources():
    src = open(path, encoding="utf-8").read()
    if "Markup(" in src or "render_template_string" in src:
        bad.append((path, "raw markup/template string"))
check("python code never builds raw HTML or template strings", not bad)

# ======================================================================== XSS: live
from html.parser import HTMLParser


class DomProbe(HTMLParser):
    """Parses a page the way a browser would and records anything an XSS payload could create."""
    def __init__(self):
        super().__init__()
        self.bad = []

    def handle_starttag(self, tag, attrs):
        names = [a[0] for a in attrs]
        if tag in ("img", "svg", "iframe", "object", "embed", "b"):
            self.bad.append(f"<{tag}> element injected")
        if tag == "script" and "src" not in names:
            self.bad.append("inline <script> injected")
        for n, v in attrs:
            if n.startswith("on"):
                self.bad.append(f"event handler attribute {n}")
            if n in ("href", "src", "action") and (v or "").strip().lower().startswith("javascript:"):
                self.bad.append("javascript: URL")
            if n == "autofocus":
                self.bad.append("autofocus attribute injected")


def dom_is_clean(page_bytes):
    probe = DomProbe()
    probe.feed(page_bytes.decode("utf-8", "replace"))
    if probe.bad:
        print("   DOM problems:", probe.bad)
    return not probe.bad


XSS = ['<script>alert(1)</script>', '"><img src=x onerror=alert(1)>', "'><svg/onload=alert(1)>",
       '" autofocus onfocus="alert(1)', "<a href=javascript:alert(1)>x</a>"]
# reflected: search box (echoed in the input value and in the 'no results' message)
for p in XSS:
    page = app.test_client().get("/", query_string={"q": p}).data
    check(f"reflected XSS in search creates no element/handler: {p[:25]}", dom_is_clean(page))
page = app.test_client().get("/", query_string={"q": XSS[3]}).data
check("attribute break-out is neutralised (quote encoded)", b'value="&#34; autofocus' in page or b"&#34; autofocus" in page)

# stored: product, profile, username, address
for i, p in enumerate(XSS[:3]):
    admin.post("/admin/products/new", data={"name": p, "description": p, "category": "xss", "price": "1", "stock": "1"})
shop = app.test_client().get("/?category=xss").data
check("stored XSS in product name is inert on the list page", dom_is_clean(shop))
pid = re.search(rb'/product/(\d+)', shop).group(1).decode()
detail = app.test_client().get(f"/product/{pid}").data
check("stored XSS in product name/description is inert on the detail page", dom_is_clean(detail))
check("admin product table is inert too", dom_is_clean(admin.get("/admin/products").data))

user.post("/account/", data={"action": "profile", "username": "<b>pwn</b>", "full_name": XSS[1], "address": XSS[2]})
acct = user.get("/account/").data
check("profile fields are inert on the account page", dom_is_clean(acct))
home = user.get("/").data
check("username in the navigation bar is inert", dom_is_clean(home))
r = app.test_client().post("/register", data={"email": "xss@x.co", "username": "<script>alert(1)</script>", "password": "Pass-phrase-4821"}, follow_redirects=True)
check("registration with a script username is inert", dom_is_clean(r.data))
nl = app.test_client().post("/newsletter", data={"email": "<script>@x.co"})
check("newsletter echo is inert", dom_is_clean(nl.data))

# ======================================================================== browser-side defences
resp = app.test_client().get("/")
csp = resp.headers["Content-Security-Policy"]
check("CSP: scripts only from our own origin", "script-src 'self'" in csp)
check("CSP: no unsafe-inline / unsafe-eval anywhere", "unsafe-inline" not in csp and "unsafe-eval" not in csp)
check("CSP: framing and base-URI abuse blocked", "frame-ancestors 'none'" in csp and "base-uri 'none'" in csp and "object-src 'none'" in csp)
check("CSP: forms may only post to our own origin", "form-action 'self'" in csp)
check("nosniff header set", resp.headers["X-Content-Type-Options"] == "nosniff")
check("clickjacking header set", resp.headers["X-Frame-Options"] == "DENY")
check("Referrer-Policy set", resp.headers["Referrer-Policy"] == "same-origin")
check("error pages carry the headers too", "Content-Security-Policy" in app.test_client().get("/nope").headers)
login = app.test_client().post("/login", data={"email": "user@secureshop.local", "password": "User#12345"})
sc = [h for h in login.headers.getlist("Set-Cookie")]
check("session cookies are HttpOnly (XSS cannot read them)", sc and all("HttpOnly" in h for h in sc))

t.finish()
