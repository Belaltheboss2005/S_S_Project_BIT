"""Capture M2 naive-vs-defended evidence (request/response transcripts + screenshots).

Needs three servers running first:
    python naive/app.py                                   # vulnerable twin   http://127.0.0.1:5001
    python app.py                                         # defended app      http://localhost:5000
    (checkout of main before the fix) flask --app app run --host localhost --port 5002   # pre-fix app

Run:  python evidence/m2/capture.py
      (SECURE_URL / NAIVE_URL / PREFIX_URL override the addresses, e.g. SECURE_URL=http://localhost:5003
       if port 5000 is taken by an older server: an old process would silently answer instead.)
Writes NN_<name>.txt (raw request + response) and NN_<name>.png (Edge headless) next to itself.
"""
import html
import os
import re
import subprocess  # evidence tooling only; never imported by the app (tests scan only the app)
import tempfile

import requests

HERE = os.path.dirname(os.path.abspath(__file__))
NAIVE = os.environ.get("NAIVE_URL", "http://127.0.0.1:5001")
SECURE = os.environ.get("SECURE_URL", "http://localhost:5000")  # must run THIS branch's code
PREFIX = os.environ.get("PREFIX_URL", "http://localhost:5002")
EDGE = r"C:\Program Files (x86)\Microsoft\Edge\Application\msedge.exe"
PROFILE = tempfile.mkdtemp(prefix="edge-evidence-")


def text_of(body):
    """Readable text of an HTML page (scripts/styles dropped, tags stripped)."""
    body = re.sub(r"(?is)<(script|style)[^>]*>.*?</\1>", "", body)
    body = re.sub(r"(?s)<[^>]+>", " ", body)
    return re.sub(r"\s+", " ", html.unescape(body)).strip()


def record(name, title, resp, note, base):
    """Write the transcript and a screenshot of exactly the HTML the server returned."""
    lines = [f"# {title}", f"# {note}", ""]
    for hop in [*resp.history, resp]:   # a POST that redirected is shown first, then the page it led to
        req = hop.request
        lines += ["---- REQUEST ----", f"{req.method} {req.url}"]
        if req.body:
            lines.append(f"Content-Type: {req.headers.get('Content-Type', '')}")
            lines.append("")
            lines.append(req.body if isinstance(req.body, str) else req.body.decode())
        lines += ["", "---- RESPONSE ----", f"HTTP {hop.status_code} {hop.reason}"]
        if hop.is_redirect:
            lines += [f"Location: {hop.headers.get('Location')}", ""]
    req = (resp.history[0] if resp.history else resp).request
    for h in ("Content-Type", "Content-Security-Policy", "X-Frame-Options"):
        if h in resp.headers:
            lines.append(f"{h}: {resp.headers[h]}")
    lines += ["", "---- BODY (text) ----", text_of(resp.text)[:3000]]
    with open(os.path.join(HERE, name + ".txt"), "w", encoding="utf-8") as f:
        f.write("\n".join(lines) + "\n")

    banner = (f'<div style="font:14px/1.4 Consolas,monospace;background:#111;color:#fff;padding:8px 12px">'
              f'<b>{html.escape(title)}</b><br>{html.escape(req.method)} {html.escape(req.url)}'
              f' &rarr; <b>HTTP {resp.status_code}</b></div>')
    page = resp.text
    page = re.sub(r"(?i)<head>", f'<head><base href="{base}/">', page, count=1) if "<head" in page.lower() \
        else f'<base href="{base}/">' + page
    page = re.sub(r"(?i)(<body[^>]*>)", r"\1" + banner.replace("\\", "\\\\"), page, count=1) \
        if "<body" in page.lower() else banner + page
    shot = os.path.join(PROFILE, name + ".html")
    with open(shot, "w", encoding="utf-8") as f:
        f.write(page)
    subprocess.run([EDGE, "--headless=new", "--disable-gpu", "--hide-scrollbars", f"--user-data-dir={PROFILE}",
                    "--window-size=1200,760", f"--screenshot={os.path.join(HERE, name + '.png')}",
                    "file:///" + shot.replace("\\", "/")], check=True, capture_output=True, timeout=60)
    print(f"{name:34} HTTP {resp.status_code}")


def secure_session():
    """A browser-like session on the defended app holding a valid CSRF token."""
    s = requests.Session()
    token = re.search(r'name="csrf_token" value="([^"]+)"', s.get(SECURE + "/product/1").text).group(1)
    return s, token


g = requests.get

# 1. Command injection
CMD = "echo COMMAND-INJECTION-WORKS & ver"
record("01_cmd_injection_naive", "Command injection - NAIVE (attack works)",
       g(NAIVE + "/exec", params={"cmd": CMD}),
       "The cmd parameter is passed to subprocess with shell=True: the server ran our command.", NAIVE)
record("02_cmd_injection_secure", "Command injection - SECURE (attack fails)",
       g(SECURE + "/exec", params={"cmd": CMD}),
       "No such endpoint and no shell call anywhere in the app (AST scan in test_m2_input_validation.py).", SECURE)

# 2. Path traversal
record("03_path_traversal_naive", "Path traversal - NAIVE (attack works)",
       g(NAIVE + "/download", params={"path": "../app.py"}),
       "path=../app.py escapes naive/ and returns the SECURE app's source code.", NAIVE)
record("04_path_traversal_secure", "Path traversal - SECURE (attack fails)",
       g(SECURE + "/download", params={"path": "../app.py"}),
       "No file-serving endpoint; open() is never called with request data.", SECURE)
record("05_path_traversal_secure_static", "Path traversal via /static - SECURE (attack fails)",
       g(SECURE + "/static/..%2fapp.py"),
       "Encoded ../ against Flask's static handler: Werkzeug safe_join refuses it (404).", SECURE)

# 3. SSRF
record("06_ssrf_naive", "SSRF - NAIVE (attack works)",
       g(NAIVE + "/fetch", params={"url": "http://127.0.0.1:5001/debug"}),
       "The server fetched an internal-only URL for us: /debug leaks SECRET_KEY and plaintext passwords.", NAIVE)
record("07_ssrf_secure", "SSRF - SECURE (attack fails)",
       g(SECURE + "/fetch", params={"url": "http://127.0.0.1:5001/debug"}),
       "No endpoint fetches a visitor-supplied URL; only fixed https hosts (Google, HIBP) are contacted.", SECURE)

# 4. Quantity / price tampering
n = requests.Session()
record("08_qty_tampering_naive", "Quantity/price tampering - NAIVE (attack works)",
       n.post(NAIVE + "/cart/add/1", data={"name": "Wireless Mouse", "price": "1", "qty": "-5"}),
       "POST /cart/add/1 with price=1&qty=-5 (hidden fields edited): cart accepts a negative total.", NAIVE)
s, token = secure_session()
record("09_qty_tampering_secure", "Quantity/price tampering - SECURE (attack fails)",
       s.post(SECURE + "/cart/add/1", data={"csrf_token": token, "quantity": "-5", "price": "1"}),
       "Same attack: quantity=-5 is refused (1-99 ASCII digits only), the price field is ignored.", SECURE)
record("10_price_ignored_secure", "Price tampering - SECURE (price comes from the DB)",
       s.post(SECURE + "/cart/add/1", data={"csrf_token": token, "quantity": "1", "price": "1"}),
       "quantity=1&price=1 posted: the cart shows the real DB price ($19.99), not $0.01.", SECURE)

# 5. Integer overflow on IDs
HUGE = "/product/99999999999999999999"
record("11_overflow_prefix", "Integer overflow - SECURE app BEFORE the fix (main @ f3b8477)",
       g(PREFIX + HUGE), "A 20-digit ID overflowed SQLite INTEGER: OverflowError, HTTP 500.", PREFIX)
record("12_overflow_secure", "Integer overflow - SECURE app AFTER the fix (feat/m2-validation)",
       g(SECURE + HUGE), "BoundedIntConverter refuses IDs above 2^63-1 during URL matching: clean 404.", SECURE)
record("13_overflow_naive", "Integer overflow - NAIVE (for comparison)",
       g(NAIVE + HUGE), "Naive formats the ID into SQL text, so it answers 'No such product' (not an overflow).", NAIVE)
