"""Cross-Site Request Forgery protection. Owner: Member 1.

Synchronizer-token pattern (OWASP CSRF Cheat Sheet):

  * Each browser session gets a random 256-bit token, kept in the signed Flask session cookie.
  * Every HTML form carries it in a hidden field
    (`<input type="hidden" name="csrf_token" value="{{ csrf_token() }}">`, autoescaped); the passkey JSON API
    sends it in the `X-CSRF-Token` header (read from a <meta> tag by static/js/passkey.js).
  * Every POST/PUT/PATCH/DELETE without a matching token is refused with 400, before any view runs.

A forged request from another site cannot read our pages (same-origin policy), so it cannot learn
the token. This is defence in depth on top of the SameSite=Strict login cookie: SameSite does not
protect the *pending* MFA state (Flask session cookie is SameSite=Lax), older browsers, or a
same-site attacker on a sibling subdomain. As a second check, a request whose Origin header names
another site is refused even if it somehow carried a token.

The token is replaced whenever the user's privilege changes (login, logout), so a token seen
before login is useless afterwards.
"""
import hmac
import secrets
from urllib.parse import urlsplit

from flask import current_app, jsonify, render_template, request, session

from identity import sessions

SAFE_METHODS = ("GET", "HEAD", "OPTIONS", "TRACE")
FIELD = "csrf_token"
HEADER = "X-CSRF-Token"


def get_token():
    token = session.get("csrf")
    if not isinstance(token, str) or len(token) < 32:
        token = secrets.token_urlsafe(32)
        session["csrf"] = token
    return token


def rotate():
    """New token after a privilege change (call after login/logout)."""
    session["csrf"] = secrets.token_urlsafe(32)


def _origin_ok():
    """Reject only when the browser positively says the request came from another origin."""
    origin = request.headers.get("Origin")
    if origin is None:
        referer = request.headers.get("Referer")
        if not referer:
            return True  # privacy settings may strip both; the token still has to match
        origin = referer
    if origin == "null":
        return False  # sandboxed iframes, data: URLs, file:// pages
    parts = urlsplit(origin)
    return f"{parts.scheme}://{parts.netloc}" == request.host_url.rstrip("/")


def protect():
    """before_request hook."""
    if request.method in SAFE_METHODS or not current_app.config["CSRF_ENABLED"]:
        return None
    sent = request.headers.get(HEADER) or request.form.get(FIELD, "")
    expected = session.get("csrf", "")
    if not _origin_ok():
        sessions.log_event("csrf_blocked", None, f"cross-origin {request.method} {request.path}"[:200])
        return _refuse("This request came from another website, so it was blocked to protect "
                       "your account. Open SecureShop directly and try again.")
    if not expected or not sent or not hmac.compare_digest(str(sent), str(expected)):
        sessions.log_event("csrf_blocked", None, f"bad token {request.method} {request.path}"[:200])
        # By far the most common honest cause: the page was open for a long time, in another tab,
        # or from before a login/logout, so its token is stale. Say so instead of a bare 400.
        return _refuse("This form has expired. Please go back, reload the page and try again.")
    return None


def _refuse(message):
    if request.is_json:
        return jsonify(error=message), 400
    return render_template("error.html", code=400, message=message), 400


def init_app(app):
    app.before_request(protect)
    app.jinja_env.globals["csrf_token"] = get_token
