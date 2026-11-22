"""Reproduce local M3 naive-vs-defended requests and save concise transcripts.

The vulnerable app is imported with a temporary SQLite database; no HTTP server or external
target is used. Run from the repository root with `python3 evidence/m3/capture.py`.
"""
import html
import importlib.util
import os
import re
import sqlite3
import sys
import tempfile
from concurrent.futures import ThreadPoolExecutor

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(os.path.dirname(HERE))
sys.path.insert(0, ROOT)
sys.path.insert(0, os.path.join(ROOT, "tests"))

from helpers import full_login, make_app  # noqa: E402


def load_naive(database):
    spec = importlib.util.spec_from_file_location(
        "m3_naive_demo", os.path.join(ROOT, "naive", "app.py")
    )
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    module.DB = database
    module.init_db()
    return module


def raw(database, sql, args=()):
    with sqlite3.connect(database) as con:
        return con.execute(sql, args).fetchall()


def body_text(body):
    body = re.sub(r"(?is)<(script|style)[^>]*>.*?</\1>", "", body)
    body = re.sub(r"(?s)<[^>]+>", " ", body)
    return re.sub(r"\s+", " ", html.unescape(body)).strip()


def save_page(name, title, request_line, response):
    screenshot_dir = os.path.join(HERE, "screenshots")
    os.makedirs(screenshot_dir, exist_ok=True)
    with open(os.path.join(ROOT, "static", "style.css"), encoding="utf-8") as css_file:
        css = css_file.read()
    page = response.get_data(as_text=True)
    page = re.sub(r'<link[^>]+href="[^"]*style\.css"[^>]*>', "", page, flags=re.IGNORECASE)
    page = re.sub(
        r'(<meta[^>]+name="csrf-token" content=")[^"]*(")',
        r"\1[redacted]\2", page, flags=re.IGNORECASE,
    )
    page = re.sub(
        r'(name="csrf_token" value=")[^"]*(")',
        r"\1[redacted]\2", page, flags=re.IGNORECASE,
    )
    page = re.sub(
        r"</head>", lambda match: f"<style>{css}</style>{match.group(0)}",
        page, count=1, flags=re.IGNORECASE,
    )
    banner = (
        '<div style="font:14px/1.4 monospace;background:#111;color:#fff;padding:8px 12px">'
        f"<b>{html.escape(title)}</b><br>{html.escape(request_line)}"
        f" &rarr; <b>HTTP {response.status_code}</b></div>"
    )
    page = re.sub(
        r"(<body[^>]*>)", lambda match: match.group(1) + banner, page,
        count=1, flags=re.IGNORECASE,
    )
    page = "\n".join(line.rstrip() for line in page.splitlines()) + "\n"
    with open(os.path.join(screenshot_dir, name), "w", encoding="utf-8") as output:
        output.write(page)


def record(name, title, method, path, status, location, body, note, form=None):
    lines = [
        f"# {title}",
        f"# {note}",
        "",
        "---- REQUEST ----",
        f"{method} {path}",
    ]
    if form:
        lines += ["Content-Type: application/x-www-form-urlencoded", "", form]
    lines += ["", "---- RESPONSE ----", f"HTTP {status}"]
    if location:
        lines.append(f"Location: {location}")
    lines += ["", "---- BODY (text) ----", body_text(body)[:1500], ""]
    with open(os.path.join(HERE, name), "w", encoding="utf-8") as output:
        output.write("\n".join(lines))
    print(f"{name:34} HTTP {status}")


def naive_idor(module):
    owner = module.app.test_client()
    owner.set_cookie("uid", "2")
    with owner.session_transaction() as state:
        state["cart"] = [1999, 1]
    owner.post("/checkout", data={"total": "1999"})
    order_id = raw(module.DB, "SELECT MAX(id) FROM orders")[0][0]
    attacker = module.app.test_client()
    attacker.set_cookie("uid", "1")
    response = attacker.get(f"/order/{order_id}")
    record(
        "01_idor_naive.txt", "Order IDOR — naive app", "GET", f"/order/{order_id} as uid=1",
        response.status_code, response.headers.get("Location"), response.get_data(as_text=True),
        "User 2 created the order; user 1 changed the numeric ID and received its stored contents.",
    )
    save_page("01_idor_naive.html", "Order IDOR — naive app",
              f"GET /order/{order_id} as uid=1", response)
    return order_id


def secure_idor():
    app = make_app()
    owner = full_login(app, "admin@secureshop.local", "Admin#12345")
    owner.post("/cart/add/1", data={"quantity": "1"})
    owner.post("/checkout")
    order_id = raw(app.db_path, "SELECT MAX(id) FROM orders")[0][0]
    other_user = full_login(app, "user@secureshop.local", "User#12345")
    response = other_user.get(f"/orders/{order_id}")
    record(
        "02_idor_defended.txt", "Order IDOR — defended app", "GET",
        f"/orders/{order_id} as user#2", response.status_code,
        response.headers.get("Location"), response.get_data(as_text=True),
        "An authenticated non-owner receives the same 404 as a missing order.",
    )
    save_page("02_idor_defended.html", "Order IDOR — defended app",
              f"GET /orders/{order_id} as user#2", response)


def coupon_comparison(module):
    vulnerable = module.app.test_client()
    with vulnerable.session_transaction() as state:
        state["cart"] = {"1": {"name": "Wireless Mouse", "price": 1999, "qty": 1}}
    codes = "A,B,A,B,A,B"
    vulnerable.post("/coupon/apply", data={"codes": codes})
    response = vulnerable.get("/cart")
    record(
        "03_coupon_stacking_naive.txt", "Coupon stacking — naive app", "POST",
        "/coupon/apply codes=A,B,A,B,A,B → GET /cart", response.status_code,
        response.headers.get("Location"), response.get_data(as_text=True),
        "Six alternating codes are accepted together and each applies another 10% discount.",
        f"codes={codes}",
    )
    save_page("03_coupon_stacking_naive.html", "Coupon stacking — naive app",
              "POST /coupon/apply codes=A,B,A,B,A,B -> GET /cart", response)

    app = make_app()
    with sqlite3.connect(app.db_path) as con:
        con.execute(
            "INSERT INTO coupons (code, percent, uses_left) VALUES ('SAVE10', 10, 5)"
        )
    client = full_login(app, "user@secureshop.local", "User#12345")
    client.post("/cart/add/1", data={"quantity": "1"})
    for code in ("WELCOME10", "SAVE10", "WELCOME10", "SAVE10", "WELCOME10", "SAVE10"):
        client.post("/cart/coupon", data={"code": code})
    response = client.get("/cart/")
    record(
        "04_coupon_stacking_defended.txt", "Coupon stacking — defended app", "GET",
        "/cart/ after six alternating coupon applications", response.status_code,
        response.headers.get("Location"), response.get_data(as_text=True),
        "Each application replaces the prior code; only the final 10% coupon is applied.",
    )
    save_page("04_coupon_stacking_defended.html", "Coupon stacking — defended app",
              "GET /cart/ after six alternating coupon applications", response)


def coupon_reuse_comparison(module):
    vulnerable = module.app.test_client()
    vulnerable.set_cookie("uid", "2")
    orders_before = raw(module.DB, "SELECT COUNT(*) FROM orders")[0][0]
    response = None
    for _ in range(2):
        with vulnerable.session_transaction() as state:
            state["cart"] = {"1": {"name": "Wireless Mouse", "price": 1999, "qty": 1}}
        vulnerable.post("/coupon/apply", data={"codes": "WELCOME10"})
        with vulnerable.session_transaction() as state:
            state["cart"] = {}
        response = vulnerable.post("/checkout", data={"total": "1799"})
    orders = raw(module.DB, "SELECT COUNT(*) FROM orders")[0][0] - orders_before
    uses = raw(module.DB, "SELECT uses FROM coupons WHERE code='WELCOME10'")[0][0]
    record(
        "14_coupon_reuse_naive.txt", "Coupon reuse — naive app", "POST",
        "/checkout after applying WELCOME10 twice", response.status_code,
        response.headers.get("Location"), response.get_data(as_text=True),
        f"Two discounted orders were accepted; coupon uses remains {uses}; new orders: {orders}.",
        "total=1799",
    )

    app = make_app()
    client = full_login(app, "user@secureshop.local", "User#12345")
    client.post("/cart/add/1", data={"quantity": "1"})
    client.post("/cart/coupon", data={"code": "WELCOME10"})
    client.post("/checkout")
    client.post("/cart/add/1", data={"quantity": "1"})
    response = client.post(
        "/cart/coupon", data={"code": "WELCOME10"}, follow_redirects=True
    )
    orders = raw(app.db_path, "SELECT COUNT(*) FROM orders")[0][0]
    record(
        "15_coupon_reuse_defended.txt", "Coupon reuse — defended app", "POST",
        "/cart/coupon after first WELCOME10 redemption", response.status_code,
        response.headers.get("Location"), response.get_data(as_text=True),
        f"Second redemption is rejected; committed order count remains {orders}.",
        "code=WELCOME10",
    )


def workflow_comparison(module):
    vulnerable = module.app.test_client()
    with vulnerable.session_transaction() as state:
        state["cart"] = {}
    response = vulnerable.post("/checkout", data={"total": "1"})
    order = raw(module.DB, "SELECT user_id, total FROM orders ORDER BY id DESC LIMIT 1")[0]
    record(
        "05_checkout_skip_naive.txt", "Unauthenticated checkout — naive app", "POST",
        "/checkout as anonymous", response.status_code, response.headers.get("Location"),
        response.get_data(as_text=True),
        f"No login or prior workflow state was required; saved order user_id={order[0]}, total={order[1]}.",
        "total=1",
    )

    app = make_app()
    client = app.test_client()
    response = client.post("/checkout", data={"total": "1"})
    record(
        "06_checkout_skip_defended.txt", "Unauthenticated checkout — defended app", "POST",
        "/checkout as anonymous", response.status_code, response.headers.get("Location"),
        response.get_data(as_text=True),
        "The login guard redirects before order creation; no order is committed.",
        "total=1",
    )


def race_comparison(module):
    orders_before = raw(module.DB, "SELECT COUNT(*) FROM orders")[0][0]

    def naive_checkout(_):
        client = module.app.test_client()
        with client.session_transaction() as state:
            state["cart"] = {}
        return client.post("/checkout", data={"total": "8000"})

    with ThreadPoolExecutor(max_workers=10) as pool:
        responses = list(pool.map(naive_checkout, range(10)))
    count = raw(module.DB, "SELECT COUNT(*) FROM orders")[0][0] - orders_before
    record(
        "07_checkout_race_naive.txt", "Concurrent checkout — naive app", "10 concurrent POSTs",
        "/checkout with total=8000", responses[0].status_code, responses[0].headers.get("Location"),
        f"{len(responses)} responses: {', '.join(str(r.status_code) for r in responses)}; orders created: {count}.",
        "Each request trusts the submitted total and creates an order without an atomic stock or credit check.",
        "total=8000",
    )

    app = make_app()
    with sqlite3.connect(app.db_path) as con:
        con.execute("UPDATE products SET price_cents=8000, stock=1 WHERE id=1")
        con.execute("UPDATE users SET credit_cents=10000, mfa_method='email' WHERE id=2")
    clients = [full_login(app, "user@secureshop.local", "User#12345") for _ in range(10)]
    for client in clients:
        client.post("/cart/add/1", data={"quantity": "1"})
    with ThreadPoolExecutor(max_workers=10) as pool:
        responses = list(pool.map(lambda client: client.post("/checkout"), clients))
    count = raw(app.db_path, "SELECT COUNT(*) FROM orders")[0][0]
    state = raw(app.db_path, "SELECT stock, (SELECT credit_cents FROM users WHERE id=2)"
                            " FROM products WHERE id=1")[0]
    record(
        "08_checkout_race_defended.txt", "Concurrent checkout — defended app",
        "10 concurrent POSTs", "/checkout for one stocked item",
        responses[0].status_code,
        responses[0].headers.get("Location"),
        f"{len(responses)} responses: {', '.join(str(r.status_code) for r in responses)}; "
        f"orders created: {count}; stock: {state[0]}; credit: {state[1]}.",
        "BEGIN IMMEDIATE, conditional stock/credit updates, and burst detection allow one order only.",
    )


def admin_log_alert():
    app = make_app(CHECKOUT_USER_MAX_REQUESTS=1, CHECKOUT_IP_MAX_REQUESTS=30)
    with sqlite3.connect(app.db_path) as con:
        con.execute("UPDATE products SET price_cents=1000, stock=5 WHERE id=1")
        con.execute("UPDATE users SET credit_cents=10000, mfa_method='email' WHERE id=2")
    clients = [full_login(app, "user@secureshop.local", "User#12345") for _ in range(2)]
    for client in clients:
        client.post("/cart/add/1", data={"quantity": "1"})
    for client in clients:
        client.post("/checkout")
    admin = full_login(app, "admin@secureshop.local", "Admin#12345")
    response = admin.get("/admin/security-log")
    record(
        "09_admin_security_log_checkout_alert.txt",
        "Admin security log — checkout burst", "GET", "/admin/security-log",
        response.status_code, response.headers.get("Location"),
        response.get_data(as_text=True),
        "The admin-only log exposes the detected checkout burst with its IP, reason and event row.",
    )
    save_page(
        "05_admin_security_log_checkout_alert.html",
        "Admin security log — checkout burst", "GET /admin/security-log", response,
    )


def admin_action_comparison(module):
    vulnerable = module.app.test_client()
    vulnerable.set_cookie("uid", "2")
    vulnerable.set_cookie("uid", "1")
    before = raw(module.DB, "SELECT credit FROM users WHERE id=2")[0][0]
    response = vulnerable.post(
        "/admin", data={"action": "credit", "uid": "2", "amount": "1000"}
    )
    after = raw(module.DB, "SELECT credit FROM users WHERE id=2")[0][0]
    audit_table = raw(
        module.DB,
        "SELECT COUNT(*) FROM sqlite_master WHERE type='table' AND name='admin_audit_events'",
    )[0][0]
    record(
        "10_admin_action_naive.txt", "Admin action attribution — naive app", "POST",
        "/admin with forged uid=1 cookie", response.status_code,
        response.headers.get("Location"), response.get_data(as_text=True),
        f"Forged identity changed user 2 credit from {before} to {after} cents; "
        f"admin_audit_events table exists: {bool(audit_table)}.",
        "action=credit&uid=2&amount=1000",
    )

    app = make_app()
    admin = full_login(app, "admin@secureshop.local", "Admin#12345")
    before = raw(app.db_path, "SELECT credit_cents FROM users WHERE id=2")[0][0]
    response = admin.post(
        "/admin/users/2", data={"action": "add_credit", "amount": "10"}
    )
    after = raw(app.db_path, "SELECT credit_cents FROM users WHERE id=2")[0][0]
    audit = raw(
        app.db_path,
        "SELECT action, object_type, object_id, before_json, after_json"
        " FROM admin_audit_events ORDER BY id DESC LIMIT 1",
    )[0]
    record(
        "11_admin_action_defended.txt", "Admin action attribution — defended app", "POST",
        "/admin/users/2 as authenticated admin", response.status_code,
        response.headers.get("Location"), response.get_data(as_text=True),
        f"Credit changed from {before} to {after}; audit={audit[0]} {audit[1]}#{audit[2]} "
        f"before={audit[3]} after={audit[4]}.",
        "action=add_credit&amount=10",
    )


def login_mail_failure_comparison(module):
    vulnerable = module.app.test_client()
    response = vulnerable.post(
        "/login", data={"email": "user@secureshop.local", "password": "User#12345"}
    )
    record(
        "12_login_mfa_naive.txt", "Login mail dependency — naive app", "POST",
        "/login with local demo credentials", response.status_code,
        response.headers.get("Location"), response.get_data(as_text=True),
        "Correct password immediately sets the unsigned uid cookie; the naive app has no MFA email step.",
    )

    app = make_app()
    client = full_login(app, "user@secureshop.local", "User#12345")
    client.post("/logout")
    app.config["MAIL_FAIL"] = True
    response = client.post(
        "/login", data={"email": "user@secureshop.local", "password": "User#12345"}
    )
    account = client.get("/account/")
    sessions = raw(
        app.db_path, "SELECT COUNT(*) FROM sessions WHERE user_id=2 AND revoked=0"
    )[0][0]
    record(
        "13_login_mfa_defended.txt", "Login mail failure — defended app", "POST",
        "/login with local demo credentials while mail is unavailable", response.status_code,
        response.headers.get("Location"), response.get_data(as_text=True),
        f"Request remains pending MFA; /account returns {account.status_code}; active sessions: {sessions}.",
    )


def workflow_bypass_comparison(module):
    vulnerable = module.app.test_client()
    vulnerable.post(
        "/login", data={"email": "user@secureshop.local", "password": "User#12345"}
    )
    response = vulnerable.get("/orders")
    record(
        "16_mfa_workflow_naive.txt", "MFA workflow bypass — naive app", "GET",
        "/orders immediately after password login", response.status_code,
        response.headers.get("Location"), response.get_data(as_text=True),
        "The password step directly sets the uid cookie; the account's orders are immediately readable.",
    )

    app = make_app()
    client = app.test_client()
    client.post(
        "/login", data={"email": "user@secureshop.local", "password": "User#12345"}
    )
    response = client.get("/account/")
    sessions = raw(
        app.db_path, "SELECT COUNT(*) FROM sessions WHERE user_id=2 AND revoked=0"
    )[0][0]
    record(
        "17_mfa_workflow_defended.txt", "MFA workflow bypass — defended app", "GET",
        "/account/ after password-only challenge", response.status_code,
        response.headers.get("Location"), response.get_data(as_text=True),
        f"Account access redirects to login while MFA is pending; active sessions: {sessions}.",
    )

    vulnerable_admin = module.app.test_client()
    vulnerable_admin.set_cookie("uid", "2")
    vulnerable_admin.set_cookie("uid", "1")
    response = vulnerable_admin.get("/admin")
    record(
        "18_admin_access_naive.txt", "Admin authorization bypass — naive app", "GET",
        "/admin after editing unsigned uid cookie", response.status_code,
        response.headers.get("Location"), response.get_data(as_text=True),
        "Changing the unsigned identity cookie from ordinary user 2 to admin 1 grants the admin page.",
    )

    app = make_app()
    user = full_login(app, "user@secureshop.local", "User#12345")
    response = user.get("/admin/security-log")
    record(
        "19_admin_access_defended.txt", "Admin authorization — defended app", "GET",
        "/admin/security-log as authenticated ordinary user", response.status_code,
        response.headers.get("Location"), response.get_data(as_text=True),
        "The role check denies the request with 403 and records the denied admin access.",
    )


def main():
    with tempfile.TemporaryDirectory(prefix="secureshop-m3-evidence-") as temp:
        module = load_naive(os.path.join(temp, "naive.db"))
        naive_idor(module)
        secure_idor()
        coupon_comparison(module)
        coupon_reuse_comparison(module)
        workflow_comparison(module)
        race_comparison(module)
        admin_log_alert()
        admin_action_comparison(module)
        login_mail_failure_comparison(module)
        workflow_bypass_comparison(module)


if __name__ == "__main__":
    main()
