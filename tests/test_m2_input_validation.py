"""M2: injection beyond SQL, input validation and bounds. Owner: Member 2.

Covers README section 7.3: command injection, path traversal, SSRF, insecure deserialization
(static code scans + live requests), and bounds/regression tests for quantities, IDs, search
text, email length and coupon codes. Buffer overflow / off-by-one and Log4Shell are N/A for a
Python app; the bounds tests here are the evidence (see docs/M2_security_notes.md).
Run: python tests/test_m2_input_validation.py"""
import ast
import base64
import glob
import os
import pickle
import sqlite3

import helpers
from helpers import ROOT, Counter, make_app

t = Counter()
check = t.check


def python_sources():
    """Secure application sources only; never scan tests/, the vulnerable naive/ demo, or the
    evidence/ capture tooling (it launches a browser and is never imported by the app)."""
    skip = {"tests", "naive", "evidence", "__pycache__", "venv", ".venv"}
    for path in glob.glob(os.path.join(ROOT, "**", "*.py"), recursive=True):
        rel = os.path.relpath(path, ROOT).replace("\\", "/")
        if not skip.intersection(rel.split("/")):
            yield rel, ast.parse(open(path, encoding="utf-8").read())


SOURCES = list(python_sources())


def dotted(node):
    """'os.system' for os.system(...), 'open' for open(...), None for anything fancier."""
    parts = []
    while isinstance(node, ast.Attribute):
        parts.append(node.attr)
        node = node.value
    if isinstance(node, ast.Name):
        parts.append(node.id)
        return ".".join(reversed(parts))
    return None


def calls(names):
    """Every call site whose dotted name is in `names` (or ends with '.<name>'), as (file, line, node)."""
    found = []
    for rel, tree in SOURCES:
        for node in ast.walk(tree):
            if isinstance(node, ast.Call):
                name = dotted(node.func)
                if name and any(name == n or name.endswith("." + n) for n in names):
                    found.append((rel, node.lineno, node))
    return found


def imports():
    """Every imported top-level module, as {module: [file:line, ...]}."""
    seen = {}
    for rel, tree in SOURCES:
        for node in ast.walk(tree):
            mods = []
            if isinstance(node, ast.Import):
                mods = [a.name for a in node.names]
            elif isinstance(node, ast.ImportFrom) and node.module and node.level == 0:
                mods = [node.module]
            for m in mods:
                seen.setdefault(m, []).append(f"{rel}:{node.lineno}")
    return seen


def uses_request(node):
    """True if the expression reads anything from Flask's `request` (user-controlled input)."""
    return any(isinstance(n, ast.Name) and n.id == "request" for n in ast.walk(node))


def where(found):
    return [f"{f}:{line}" for f, line, _ in found]


IMPORTS = imports()
check("scan sees the secure app (sanity: at least 20 source files)", len(SOURCES) >= 20)

# ======================================================================== COMMAND INJECTION: static
shell_mods = sorted(m for m in IMPORTS if m.split(".")[0] in ("subprocess", "pty", "commands"))
check("no subprocess / pty module is imported", not shell_mods)
shell_calls = calls(["os.system", "os.popen", "os.execv", "os.execl", "os.execvp", "os.execlp",
                     "os.execve", "os.spawnl", "os.spawnv", "os.posix_spawn", "os.startfile"])
check("no os.system / popen / exec* / spawn* call", not shell_calls)
if shell_calls:
    print("   found:", where(shell_calls))
code_exec = [c for c in calls(["eval", "exec", "compile", "__import__"]) if isinstance(c[2].func, ast.Name)]
check("no eval / exec / compile / __import__ (code injection)", not code_exec)
if code_exec:
    print("   found:", where(code_exec))
shell_true = []
for rel, tree in SOURCES:
    for node in ast.walk(tree):
        if isinstance(node, ast.keyword) and node.arg == "shell" and getattr(node.value, "value", None) is True:
            shell_true.append((rel, node.value.lineno, node))
check("no shell=True anywhere", not shell_true)

# ======================================================================== PATH TRAVERSAL: static
file_calls = calls(["open", "io.open", "os.open", "read_text", "read_bytes", "write_text", "write_bytes",
                    "send_file", "send_from_directory", "safe_join", "os.remove", "os.unlink", "shutil.rmtree"])
tainted_files = [c for c in file_calls if uses_request(c[2])]
check("no file is opened/served/deleted with a path taken from the request", not tainted_files)
if tainted_files:
    print("   tainted:", where(tainted_files))
served = calls(["send_file", "send_from_directory"])
check("no route serves files itself (only Flask's /static handler)", not served)
open_sites = sorted({f for f, _, _ in calls(["open", "io.open", "os.open"])})
check("the only file the app opens is .env in config.py", open_sites == ["config.py"])
if open_sites != ["config.py"]:
    print("   open() in:", open_sites)

# ======================================================================== SSRF: static
NET_CLIENTS = {"requests", "urllib.request", "urllib3", "httpx", "aiohttp", "http.client", "socket",
               "pycurl", "smtplib", "ftplib", "telnetlib", "xmlrpc.client"}
net_mods = {m: sites for m, sites in IMPORTS.items() if m in NET_CLIENTS}
allowed = {"requests": {"identity/google_login.py", "identity/passwords.py"},
           "smtplib": {"services/mailer.py"}}
unexpected = [f"{m} in {s}" for m, sites in net_mods.items() for s in sites
              if s.split(":")[0] not in allowed.get(m, set())]
check("outbound network code exists only in google_login, passwords (HIBP) and mailer", not unexpected)
if unexpected:
    print("   unexpected:", unexpected)

module_consts = {}
for rel, tree in SOURCES:
    for node in tree.body:
        if isinstance(node, ast.Assign) and isinstance(node.value, ast.Constant) and isinstance(node.value.value, str):
            for tgt in node.targets:
                if isinstance(tgt, ast.Name):
                    module_consts[(rel, tgt.id)] = node.value.value


def fixed_https_url(rel, node):
    """True if the URL is https:// with a host chosen by the code, not by the visitor."""
    if isinstance(node, ast.Constant) and isinstance(node.value, str):
        return node.value.startswith("https://")
    if isinstance(node, ast.Name):
        return module_consts.get((rel, node.id), "").startswith("https://")
    if isinstance(node, ast.JoinedStr) and node.values and isinstance(node.values[0], ast.Constant):
        head = node.values[0].value  # the host must be inside the constant prefix
        return head.startswith("https://") and "/" in head[len("https://"):]
    return False


http_calls = calls(["requests.get", "requests.post", "requests.put", "requests.delete", "requests.head",
                    "requests.patch", "requests.request", "urlopen"])
bad_urls = []
for rel, line, node in http_calls:
    url = node.args[0] if node.args else next((k.value for k in node.keywords if k.arg == "url"), None)
    if url is None or not fixed_https_url(rel, url) or uses_request(url):
        bad_urls.append(f"{rel}:{line}")
check("every outbound HTTP call targets a fixed https:// host (no user-chosen URL)",
      http_calls and not bad_urls)
if bad_urls:
    print("   user-influenced URL:", bad_urls)
check("exactly the two known outbound calls exist (Google token, HIBP range)", len(http_calls) == 2)
smtp = calls(["smtplib.SMTP", "smtplib.SMTP_SSL"])
check("SMTP host comes from server config, never from the request", smtp and not any(uses_request(n) for _, _, n in smtp))

# ======================================================================== INSECURE DESERIALIZATION: static
deser = sorted(m for m in IMPORTS if m.split(".")[0] in ("pickle", "cPickle", "_pickle", "marshal", "shelve",
                                                       "dill", "jsonpickle", "yaml", "joblib"))
check("no pickle / marshal / shelve / yaml / dill / jsonpickle import", not deser)
if deser:
    print("   found:", deser)

# ======================================================================== live app
app = make_app(PROPAGATE_EXCEPTIONS=False)  # a crash must show up as a 500, not abort the suite
check("Flask session uses signed JSON, not pickle",
      type(app.session_interface.serializer).__name__ == "TaggedJSONSerializer")

anon = app.test_client()
cookie_name = app.config.get("SESSION_COOKIE_NAME", "session")
evil = base64.urlsafe_b64encode(pickle.dumps(("os.system", "whoami"))).decode()
anon.set_cookie(cookie_name, evil)
r = anon.get("/cart/")
with anon.session_transaction() as s:
    check("forged pickle session cookie is ignored (200, no cart restored)",
          r.status_code == 200 and not s.get("cart"))

real = app.test_client()
real.post("/cart/add/1", data={"quantity": "2"})
signed = real.get_cookie(cookie_name).value
payload, rest = signed.split(".", 1)
forged = base64.urlsafe_b64encode(b'{"cart":{"1":99999}}').decode().rstrip("=") + "." + rest
attacker = app.test_client()
attacker.set_cookie(cookie_name, forged)
with attacker.session_transaction() as s:
    check("tampered session cookie fails the signature and is discarded", "cart" not in s)

# ======================================================================== PATH TRAVERSAL / CMD / SSRF: live
c = app.test_client()
check("a real static file is served", c.get("/static/style.css").status_code == 200)
traversal = ["/static/../app.py", "/static/..%2fapp.py", "/static/%2e%2e/app.py", "/static/%2e%2e%2fapp.py",
             "/static/..%5capp.py", "/static/....//app.py", "/static/%252e%252e/app.py",
             "/static/../../../../windows/win.ini", "/static/..%2f..%2f.env", "/static/..%c0%afapp.py"]
leaks = [u for u in traversal if c.get(u).status_code != 404 or b"create_app" in c.get(u).data]
check("static path-traversal variants all 404 and never return source or .env", not leaks)
if leaks:
    print("   leaked:", leaks)
naive_routes = ["/exec?cmd=whoami", "/download?path=../app.py", "/fetch?url=http://127.0.0.1:5000/", "/debug"]
check("the naive demo's /exec, /download, /fetch, /debug do not exist here",
      all(c.get(u).status_code == 404 for u in naive_routes))
check("shell metacharacters in search are plain text", c.get("/?q=;whoami|id`ls`$(id)").status_code == 200)

# ======================================================================== BOUNDS: integer IDs (overflow)
HUGE = "9" * 25                      # > 2**63-1: used to crash SQLite with OverflowError (500)
id_rules = [r for r in app.url_map.iter_rules() if "<int:" in r.rule]
check("bounded int converter is installed on every ID route",
      id_rules and all(type(r._converters[a]).__name__ == "BoundedIntConverter" for r in id_rules for a in r.arguments))
crashed = []
for rule in id_rules:
    for value in (HUGE, str(2**63), "0"):
        url = rule.rule
        for arg in rule.arguments:
            url = url.replace(f"<int:{arg}>", value)
        method = "POST" if "POST" in rule.methods else "GET"
        r = app.test_client().open(url, method=method)
        if r.status_code != 404:
            crashed.append(f"{method} {url} -> {r.status_code}")
check(f"all {len(id_rules)} ID routes answer 404 (not 500) for 0, 2**63 and a 25-digit ID", not crashed)
if crashed:
    print("   ", crashed)
check("largest SQLite id (2**63-1) is a clean 404", c.get(f"/product/{2**63 - 1}").status_code == 404)
check("negative id never matches", c.get("/product/-1").status_code == 404)

# ======================================================================== BOUNDS: quantity
from cart.cart import MAX_QTY, parse_qty  # noqa: E402

check("parse_qty accepts the edges 1 and 99", parse_qty("1") == 1 and parse_qty("99") == 99 and MAX_QTY == 99)
BAD_QTY = ["0", "-1", "100", "999", "9" * 30, "1.5", "1e2", "abc", "", "+5", " 5", "1_0", "0x10",
           "٣", "５", "5\x00", "NaN", "inf", "-0"]
check("parse_qty rejects zero, negative, >99, huge, decimal, signs, spaces, unicode digits",
      all(parse_qty(v) is None for v in BAD_QTY) and parse_qty(None) is None)

q = app.test_client()
added = []
for v in BAD_QTY:
    q.post("/cart/add/1", data={"quantity": v})
    with q.session_transaction() as s:
        if s.get("cart"):
            added.append(v)
check("live: no bad quantity ever reaches the cart", not added)
q.post("/cart/add/1", data={"quantity": "3"})
for v in BAD_QTY:
    q.post("/cart/update/1", data={"quantity": v})
with q.session_transaction() as s:
    check("live: bad quantities on update leave the line unchanged", s.get("cart") == {"1": 3})
q.post("/cart/add/1", data={"quantity": "99"})
with q.session_transaction() as s:
    check("adding past stock is refused (stock 50, would be 102)", s.get("cart") == {"1": 3})
for _ in range(40):
    q.post("/cart/add/2", data={"quantity": "9"})   # stock 30: repeated adds cannot exceed it
with q.session_transaction() as s:
    check("repeated adds never exceed stock or the 99 cap", s["cart"].get("2", 0) <= 30)

# ======================================================================== inactive (withdrawn) products
with app.app_context():
    con = sqlite3.connect(app.db_path)
    con.execute("UPDATE products SET active = 0 WHERE id = 4")
    con.commit()
w = app.test_client()
check("withdrawn product page is 404", w.get("/product/4").status_code == 404)
w.post("/cart/add/4", data={"quantity": "1"})
with w.session_transaction() as s:
    check("withdrawn product cannot be added", "4" not in s.get("cart", {}))
w.post("/cart/add/5", data={"quantity": "1"})
con.execute("UPDATE products SET active = 0 WHERE id = 5")
con.commit()
w.post("/cart/update/5", data={"quantity": "2"})
with w.session_transaction() as s:
    check("updating a line whose product was withdrawn removes it", "5" not in s.get("cart", {}))
# fresh client: `w` still holds an unread "Added Laptop Stand" flash message
check("withdrawn product is hidden from search", b"Laptop Stand" not in app.test_client().get("/?q=Laptop").data)

# ======================================================================== BOUNDS: search text and LIKE
check("positive control: search finds 'Mouse'", b"Wireless Mouse" in c.get("/?q=Mouse").data)
r = c.get("/?q=" + "a" * 5000)
check("5000-char search answers 200", r.status_code == 200)
check("search text is capped at 100 characters", b"a" * 100 in r.data and b"a" * 101 not in r.data)
check("5000-char category answers 200", c.get("/?category=" + "x" * 5000).status_code == 200)
check("'_' is literal inside a word (W_reless does not match Wireless)", b"Wireless Mouse" not in c.get("/?q=W_reless").data)
check("'%' is literal inside a word", b"Wireless Mouse" not in c.get("/?q=Wire%25Mouse").data)
check("backslash and NUL in search do not crash", c.get("/?q=%5C").status_code == 200 and c.get("/?q=a%00b").status_code == 200)

# ======================================================================== BOUNDS: email length (lab: truncation)
PASSWORD = "Copper-lantern-orbit-7319"


def email_of(length):
    domain = "example.com"
    return "u" * (length - len(domain) - 1) + "@" + domain


def users_like(prefix):
    con2 = sqlite3.connect(app.db_path)
    rows = con2.execute("SELECT email FROM users WHERE email LIKE ?", (prefix[:20] + "%",)).fetchall()
    con2.close()
    return [r[0] for r in rows]


e255, e254 = email_of(255), email_of(254)
check("test emails have the intended lengths", len(e255) == 255 and len(e254) == 254)
r = app.test_client().post("/register", data={"email": e255, "username": "longmail", "password": PASSWORD})
check("255-char email is rejected at registration", b"valid email" in r.data)
check("...and is NOT silently truncated to 254 and stored", users_like(e255) == [])
r = app.test_client().post("/register", data={"email": e254, "username": "longmail", "password": PASSWORD})
check("254-char email (the RFC 5321 maximum) is accepted", r.status_code == 302 and users_like(e254) == [e254])
r = app.test_client().post("/login", data={"email": "x" * 10000 + "@a.co", "password": "x"})
check("10 000-char email at login is handled without error", r.status_code in (200, 302, 429))
r = app.test_client().post("/newsletter", data={"email": email_of(255)})
con3 = sqlite3.connect(app.db_path)
check("255-char email is rejected by the newsletter, nothing stored",
      b"valid email" in r.data and con3.execute("SELECT COUNT(*) FROM newsletter").fetchone()[0] == 0)
con3.close()

# ======================================================================== BOUNDS: coupon code
k = app.test_client()
k.post("/cart/add/1", data={"quantity": "1"})
r = k.post("/cart/coupon", data={"code": "W" * 100000}, follow_redirects=True)
check("100 000-char coupon code is handled and refused", r.status_code == 200 and b"invalid" in r.data)
r = k.post("/cart/coupon", data={"code": "WELCOME10" + "X" * 40}, follow_redirects=True)
check("over-long code is not truncated into a valid one", b"invalid" in r.data)
r = k.post("/cart/coupon", data={"code": "' OR '1'='1"}, follow_redirects=True)
check("SQLi in coupon code is refused", b"invalid" in r.data)
r = k.post("/cart/coupon", data={"code": " welcome10 "}, follow_redirects=True)
check("positive control: the real coupon still applies", b"WELCOME10 applied" in r.data)

t.finish()
