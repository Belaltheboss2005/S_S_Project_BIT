"""Login with Google (OpenID Connect, authorization-code flow + PKCE). Owner: Member 2.

The button is always shown. Until GOOGLE_CLIENT_ID and GOOGLE_CLIENT_SECRET are set, clicking it
explains that Google login is not configured yet.

Protections: `state` (login-CSRF), `nonce` (ID-token replay), PKCE (code interception), ID token
signature/audience/issuer/expiry verified by google-auth, `email_verified` required, fixed
redirect URI from config (never built from the Host header), safe account linking (see
`resolve_user`). Google identity verification is the first factor; a local MFA factor must also
be completed, or enrolled on the first sign-in, before the app creates an authenticated session.
"""
import base64
import hashlib
import hmac
import re
import secrets
import sqlite3
import time
from urllib.parse import urlencode

import requests
from flask import Blueprint, current_app, flash, g, redirect, request, session, url_for
from identity.password_hash import generate_password_hash

from identity import challenges, sessions
from identity.auth import finish_login
from db import get_db

bp = Blueprint("google", __name__, url_prefix="/auth/google")

AUTH_URL = "https://accounts.google.com/o/oauth2/v2/auth"
TOKEN_URL = "https://oauth2.googleapis.com/token"
STATE_TTL = 600
ID_TOKEN_CLOCK_SKEW_SECONDS = 60


def enabled():
    cfg = current_app.config
    return bool(cfg["GOOGLE_CLIENT_ID"] and cfg["GOOGLE_CLIENT_SECRET"])


def _not_configured():
    flash("Google login is not set up on this server yet. The site owner must add "
          "GOOGLE_CLIENT_ID and GOOGLE_CLIENT_SECRET to the .env file (see the README).", "error")
    return redirect(url_for("auth.login"))


@bp.route("/start")
def start():
    if not enabled():
        return _not_configured()
    cfg = current_app.config
    state, nonce = secrets.token_urlsafe(32), secrets.token_urlsafe(32)
    verifier = secrets.token_urlsafe(64)
    challenge = base64.urlsafe_b64encode(hashlib.sha256(verifier.encode()).digest()).rstrip(b"=").decode()
    session["google_oauth"] = {"state": state, "nonce": nonce, "verifier": verifier, "ts": int(time.time())}
    query = urlencode({
        "client_id": cfg["GOOGLE_CLIENT_ID"],
        "redirect_uri": cfg["GOOGLE_REDIRECT_URI"],
        "response_type": "code",
        "scope": "openid email profile",
        "state": state,
        "nonce": nonce,
        "code_challenge": challenge,
        "code_challenge_method": "S256",
        "prompt": "select_account",
    })
    return redirect(f"{AUTH_URL}?{query}")


# The two functions below are the only ones that talk to Google, so tests can replace them.
def exchange_code(code, verifier):
    cfg = current_app.config
    resp = requests.post(TOKEN_URL, data={
        "code": code,
        "client_id": cfg["GOOGLE_CLIENT_ID"],
        "client_secret": cfg["GOOGLE_CLIENT_SECRET"],
        "redirect_uri": cfg["GOOGLE_REDIRECT_URI"],
        "grant_type": "authorization_code",
        "code_verifier": verifier,
    }, timeout=10)
    resp.raise_for_status()
    return resp.json()["id_token"]


def verify_id_token(raw_token):
    from google.auth.transport import requests as google_requests
    from google.oauth2 import id_token
    return id_token.verify_oauth2_token(
        raw_token, google_requests.Request(), current_app.config["GOOGLE_CLIENT_ID"],
        clock_skew_in_seconds=ID_TOKEN_CLOCK_SKEW_SECONDS)


def _fail(message, event, detail=""):
    sessions.log_event(event, None, detail)
    flash(message, "error")
    return redirect(url_for("auth.login"))


def _log_google_failure(stage, exc):
    response = getattr(exc, "response", None)
    status = getattr(response, "status_code", None)
    provider_error = None
    verification_error = None
    if response is not None:
        try:
            payload = response.json()
        except (AttributeError, ValueError):
            payload = None
        if isinstance(payload, dict):
            candidate = payload.get("error")
            if isinstance(candidate, str) and re.fullmatch(r"[A-Za-z0-9_-]{1,64}", candidate):
                provider_error = candidate
    if stage == "ID token verification":
        message = str(exc).lower()
        known_errors = (
            ("wrong audience", "wrong_audience"),
            ("used too early", "token_issued_in_future"),
            ("token expired", "token_expired"),
            ("unsupported signature algorithm", "unsupported_signature_algorithm"),
            ("requires the cryptography package", "missing_cryptography"),
        )
        verification_error = next(
            (category for marker, category in known_errors if marker in message), None)
    stage_key = stage.lower().replace(" ", "_")
    detail = ("stage={} exception={} http_status={} provider_error={} verification_error={}"
              .format(stage_key, type(exc).__name__, status or "-", provider_error or "-",
                      verification_error or "-"))
    current_app.logger.warning(
        "Google OAuth %s failed (exception=%s, http_status=%s, provider_error=%s, "
        "verification_error=%s)",
        stage, type(exc).__name__, status or "-", provider_error or "-", verification_error or "-")
    return detail


@bp.route("/callback")
def callback():
    if not enabled():
        return _not_configured()
    saved = session.pop("google_oauth", None)  # single use
    if request.args.get("error"):
        flash("Google sign-in was cancelled.", "info")
        return redirect(url_for("auth.login"))

    state, code = request.args.get("state", ""), request.args.get("code", "")
    if (not saved or int(time.time()) - saved["ts"] > STATE_TTL or not code
            or not hmac.compare_digest(state, saved["state"])):
        return _fail("Google sign-in could not be verified. Please try again.", "oauth_state_invalid")

    try:
        raw_token = exchange_code(code, saved["verifier"])
    except Exception as exc:
        detail = _log_google_failure("code exchange", exc)
        return _fail("Google sign-in failed. Please try again.", "oauth_token_invalid", detail)
    try:
        claims = verify_id_token(raw_token)
    except Exception as exc:
        detail = _log_google_failure("ID token verification", exc)
        return _fail("Google sign-in failed. Please try again.", "oauth_token_invalid", detail)

    if not hmac.compare_digest(str(claims.get("nonce", "")), saved["nonce"]):
        return _fail("Google sign-in could not be verified. Please try again.", "oauth_nonce_invalid")
    sub, email = claims.get("sub"), str(claims.get("email", "")).strip().lower()
    if not sub or not email or claims.get("email_verified") is not True:
        return _fail("Your Google email address is not verified.", "oauth_email_unverified")

    user = resolve_user(str(sub), email)
    if user is None:
        return _fail("This account cannot sign in with Google.", "oauth_denied", email[:100])
    if g.auth_session is not None:
        sessions.revoke(g.auth_session["id"], "google_mfa_pending")
        g.clear_auth_cookie = True
    challenges.clear()
    challenges.create(user["id"], "login", provider="google")
    if user["mfa_method"] == "email":
        from identity.mfa import report_issue, send_login_code
        report_issue(send_login_code(user))
    flash("Google verified your identity. Complete or set up a local second factor to continue.", "info")
    return redirect(url_for("mfa.gate"))


def _username_from(email):
    name = re.sub(r"[^A-Za-z0-9._-]", "", email.split("@")[0])[:30]
    return name if len(name) >= 3 else (name + "user")[:30]


def resolve_user(sub, email):
    """Find, link or create the local account for a verified Google identity. None = refuse."""
    db = get_db()
    user = db.execute("SELECT * FROM users WHERE google_sub = ?", (sub,)).fetchone()
    if user is not None:
        return user if user["active"] else None

    user = db.execute("SELECT * FROM users WHERE email = ?", (email,)).fetchone()
    if user is not None:
        if not user["active"] or user["google_sub"]:
            return None  # disabled, or already tied to a different Google identity
        if not user["confirmed"]:
            # Pre-hijack defence: someone may have registered this address with a password they
            # know but never confirmed it. The real owner has now proven the address through
            # Google, so take the account over: discard that password, passkeys and sessions.
            db.execute(
                "UPDATE users SET password_hash = ?, confirmed = 1,"
                " mfa_method = NULL, auth_provider = 'google', google_sub = ? WHERE id = ?",
                (generate_password_hash(secrets.token_urlsafe(48)), sub, user["id"]))
            db.execute(
                "DELETE FROM auth_challenges WHERE user_id = ? AND kind = 'login'",
                (user["id"],),
            )
            db.execute("DELETE FROM passkeys WHERE user_id = ?", (user["id"],))
            sessions.revoke_all_for_user(user["id"], reason="google_takeover_of_unconfirmed")
            sessions.log_event("google_claimed_unconfirmed", user["id"])
        else:
            db.execute("UPDATE users SET google_sub = ? WHERE id = ?", (sub, user["id"]))
            sessions.log_event("google_linked", user["id"])
        db.commit()
        return db.execute("SELECT * FROM users WHERE id = ?", (user["id"],)).fetchone()

    try:
        cur = db.execute(
            "INSERT INTO users (email, username, password_hash, confirmed, credit_cents, auth_provider, google_sub)"
            " VALUES (?, ?, ?, 1, ?, 'google', ?)",
            (email, _username_from(email), generate_password_hash(secrets.token_urlsafe(48)),
             current_app.config["STARTING_CREDIT_CENTS"], sub))
        db.commit()
    except sqlite3.IntegrityError:
        db.rollback()
        return None
    sessions.log_event("google_account_created", cur.lastrowid)
    return db.execute("SELECT * FROM users WHERE id = ?", (cur.lastrowid,)).fetchone()
