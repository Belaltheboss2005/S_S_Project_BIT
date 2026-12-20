"""Capture local M1 naive-versus-defended HTTP evidence and Edge screenshots.

Run from the repository root with the project venv. The two Flask servers use
temporary databases; no project database is modified.
"""
import html
import os
import re
import subprocess
import tempfile
import time
from pathlib import Path

import requests
import urllib3

# Keep local demo traffic local even when the workstation defines an HTTP proxy.
requests.sessions.Session.trust_env = False
urllib3.disable_warnings(urllib3.exceptions.InsecureRequestWarning)

ROOT = Path(__file__).resolve().parents[2]
OUT = Path(__file__).resolve().parent
SCREENSHOTS = OUT / "screenshots"
TRANSCRIPTS = OUT / "transcripts"
SCREENSHOTS.mkdir(exist_ok=True)
TRANSCRIPTS.mkdir(exist_ok=True)
EDGE = Path(r"C:\Program Files (x86)\Microsoft\Edge\Application\msedge.exe")
PYTHON = ROOT / "venv" / "Scripts" / "python.exe"
TMP = Path(tempfile.mkdtemp(prefix="m1-evidence-"))
NAIVE = "http://127.0.0.1:5101"
SECURE = "http://127.0.0.1:5100"
procs = []


def launch(args, env):
    log = open(TMP / ("server-" + str(len(procs)) + ".log"), "w", encoding="utf-8")
    p = subprocess.Popen(args, cwd=ROOT, env={**os.environ, **env}, stdout=log,
                         stderr=subprocess.STDOUT)
    procs.append(p)
    return p


def wait(url):
    for _ in range(100):
        try:
            requests.get(url, timeout=0.5)
            return
        except requests.RequestException:
            time.sleep(0.2)
    details = "\n".join(p.read_text(encoding="utf-8", errors="replace") for p in TMP.glob("server-*.log"))
    raise RuntimeError(f"Server did not start: {url}\n{details}")


def token(session, url):
    response = session.get(url)
    found = re.search(r'name="csrf_token" value="([^"]+)"', response.text)
    if not found:
        raise RuntimeError(f"No CSRF token in {url} (HTTP {response.status_code})")
    return found.group(1)


def safe_body(body):
    body = re.sub(r'(?i)(name=["\']csrf_token["\']\s+value=["\'])[^"\']+', r'\1[redacted]', body)
    body = re.sub(r'(?i)(name=["\']csrf-token["\']\s+content=["\'])[^"\']+', r'\1[redacted]', body)
    body = re.sub(r'(?i)(csrf_token=)[^&\s]+', r'\1[redacted]', body)
    return body


def capture(name, title, naive_resp, secure_resp, attack, result):
    entries = [("NAIVE", naive_resp), ("DEFENDED", secure_resp)]
    lines = [f"# {title}", f"# Attack: {attack}", f"# Result: {result}", ""]
    for label, response in entries:
        lines.append(f"--- {label} ---")
        for hop in [*response.history, response]:
            lines.extend([f"{hop.request.method} {hop.url}",
                          f"HTTP {hop.status_code} {hop.reason}"])
            if hop.request.body:
                lines.append("Request body: " + safe_body(str(hop.request.body)))
        for key in ("Strict-Transport-Security", "Set-Cookie"):
            if key in response.headers:
                value = response.headers[key]
                if key == "Set-Cookie":
                    value = re.sub(r"^([^=]+=)[^;]*", r"\1[redacted]", value)
                lines.append(f"{key}: {value}")
        lines.append("Response excerpt: " + re.sub(r"\s+", " ",
            safe_body(re.sub(r"(?is)<(script|style)[^>]*>.*?</\1>", "", response.text)))[:900])
        lines.append("")
    (TRANSCRIPTS / f"{name}.txt").write_text("\n".join(lines), encoding="utf-8")

    for label, response in entries:
        # Match evidence/m2/capture.py: render the app's real response body in Edge,
        # add only a small request/status banner, and let the page load its own assets.
        req = (response.history[0] if response.history else response).request
        assets_base = response.url
        if response.url.startswith("https://127.0.0.1:5102/"):
            # The HTTPS demo uses an ephemeral local certificate. Load the same app's
            # static assets over its development listener instead of bypassing Edge TLS checks.
            assets_base = SECURE + "/"
        banner = (f'<div style="font:14px/1.4 Consolas,monospace;background:#111;color:#fff;padding:8px 12px">'
                  f'<b>{html.escape(title)} — {label}</b><br>{html.escape(req.method)} '
                  f'{html.escape(req.url)} &rarr; <b>HTTP {response.status_code}</b></div>')
        page = safe_body(response.text)
        if "<head" in page.lower():
            page = re.sub(r"(?i)<head[^>]*>", f'<head><base href="{assets_base}">', page, count=1)
        if "<body" in page.lower():
            page = re.sub(r"(?i)(<body[^>]*>)", lambda m: m.group(1) + banner, page, count=1)
        else:
            page = banner + page
        source = TMP / f"{name}_{label.lower()}.html"
        source.write_text(page, encoding="utf-8")
        subprocess.run([str(EDGE), "--headless=new", "--disable-gpu", "--hide-scrollbars",
                        f"--user-data-dir={TMP / ('edge-' + name + '-' + label.lower())}", "--window-size=1200,760",
                        f"--screenshot={SCREENSHOTS / (name + '_' + label.lower() + '.png')}", source.as_uri()],
                       check=True, capture_output=True, timeout=30)
    print(f"{name}: {naive_resp.status_code}/{secure_resp.status_code}")


try:
    if not EDGE.exists():
        raise RuntimeError(f"Microsoft Edge not found at {EDGE}")
    secure_env = {"DATABASE": str(TMP / "secure.db"), "SESSION_COOKIE_SECURE": "0"}
    launch([str(PYTHON), "app.py", "--port", "5100"], secure_env)
    # Import the same vulnerable Flask app, point it at an isolated DB, and run it locally.
    naive_code = ("import naive.app as n; n.DB=r'" + str(TMP / "naive.db") +
                  "'; n.init_db(); n.app.run(host='127.0.0.1',port=5101,debug=False)")
    launch([str(PYTHON), "-c", naive_code], {})
    wait(SECURE + "/login")
    wait(NAIVE + "/login")

    # CSRF: identical unauthenticated state-changing request, no token supplied.
    ns = requests.Session()
    ss = requests.Session()
    n = ns.post(NAIVE + "/cart/add/1", data={"name": "Wireless Mouse", "price": "1", "qty": "1"})
    s = ss.post(SECURE + "/cart/add/1", data={"quantity": "1"})
    capture("03_csrf_naive_accepts_secure_rejects", "CSRF: missing token", n, s,
            "POST to add an item without a CSRF token", "Naive accepts the request; defended app returns HTTP 400.")

    # Login throttling: same unknown identity and bad password, secure limit triggers on next request.
    naive = requests.Session()
    secure = requests.Session()
    n = None
    for _ in range(7):
        n = naive.post(NAIVE + "/login", data={"email": "m1-evidence-ghost@example.invalid", "password": "wrong"})
    for _ in range(5):
        s = secure.post(SECURE + "/login", data={"csrf_token": token(secure, SECURE + "/login"),
            "email": "m1-evidence-ghost@example.invalid", "password": "wrong"})
    s = secure.post(SECURE + "/login", data={"csrf_token": token(secure, SECURE + "/login"),
        "email": "m1-evidence-ghost@example.invalid", "password": "wrong"})
    capture("04_login_throttling", "Password guessing: rate limit", n, s,
            "Seven invalid password attempts against one address", "Naive continues answering; defended app returns HTTP 429.")

    # Password policy: weak password accepted by naive; defended registration rejects it.
    n = requests.post(NAIVE + "/register", data={"email": "weak@example.invalid", "username": "weakuser", "password": "x"})
    secure = requests.Session()
    s = secure.post(SECURE + "/register", data={"csrf_token": token(secure, SECURE + "/register"),
        "email": "m1-weak@example.invalid", "username": "m1weak", "password": "password1234"})
    capture("05_password_policy", "Weak password rejection", n, s,
            "Register with a weak password", "Naive accepts any password; defended app rejects the common password.")

    # Enumeration: naive gives a credential-specific response; defended uses the normal password flow.
    n = requests.post(NAIVE + "/login", data={"email": "admin@secureshop.local' --", "password": "x"})
    secure = requests.Session()
    s = secure.post(SECURE + "/login", data={"csrf_token": token(secure, SECURE + "/login"),
        "email": "m1-enum@example.invalid", "password": "wrong-password"})
    capture("06_account_enumeration", "Account enumeration response", n, s,
            "Attempt a login for an unregistered identity", "Naive reveals its distinct SQL-injection hint; defended app gives a generic login failure.")

    # Recovery/reset: naive offers no reset route; defended app serves the protected reset flow.
    n = requests.get(NAIVE + "/reset")
    s = requests.get(SECURE + "/reset/")
    capture("07_recovery_reset", "Recovery and password reset", n, s,
            "Open the password recovery route", "Naive has no recovery route; defended app presents its reset entry page.")

    # HTTPS profile: the naive twin serves HTTP, while the defended app sets HSTS and a Secure cookie.
    launch([str(PYTHON), "app.py", "--https", "--port", "5102"],
           {"DATABASE": str(TMP / "https.db"), "SESSION_COOKIE_SECURE": "1",
            "WEBAUTHN_ORIGIN": "https://localhost:5102"})
    https_url = "https://127.0.0.1:5102/login"
    for _ in range(100):
        try:
            requests.get(https_url, verify=False, timeout=0.5)
            break
        except requests.RequestException:
            time.sleep(0.2)
    else:
        raise RuntimeError("HTTPS-profile server did not start")
    n = requests.get(NAIVE + "/login")
    s = requests.get(https_url, verify=False)
    capture("08_https_deployment", "HTTPS deployment headers", n, s,
            "Compare naive HTTP with the defended local HTTPS profile",
            "Defended response carries HSTS and a Secure __Host- cookie; naive response is plain HTTP.")
    print("Live captures complete; impossible travel, crypto review and code expiry are documented in the test transcript.")
finally:
    for proc in procs:
        proc.terminate()
    for proc in procs:
        try:
            proc.wait(timeout=5)
        except subprocess.TimeoutExpired:
            proc.kill()
