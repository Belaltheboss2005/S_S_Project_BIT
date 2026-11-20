"""Server-side login sessions bound to the client that created them. Owner: Member 1.

The browser only ever holds a random, opaque token. The server stores a SHA-256 hash of it
next to the user it belongs to and a fingerprint of the client that logged in (User-Agent hash
plus network prefix). A request is accepted only if ALL of these hold:

  * the token matches a stored session,
  * the session is not revoked, idle-expired or past its absolute lifetime,
  * the client fingerprint matches the one recorded at login.

A stolen cookie replayed from another browser or network fails the fingerprint check, and the
session is revoked on the spot (fail closed), so the thief cannot retry from a matching client
later and the real user simply logs in again. Tokens also rotate periodically, so a copied
token goes stale on its own.

"Impossible travel" (logging and alerting, see check_travel): every change of client IP within a
session is written to the audit log. A jump to a *distant* network (different /16 for IPv4, /32
for IPv6) sooner than TRAVEL_WINDOW after the previous request is flagged, the user is emailed
once per session, and with TRAVEL_ACTION=revoke the session is also ended. Without a GeoIP
database the network distance is a heuristic, not geography; see docs/M1_security_notes.md.
"""
import hashlib
import ipaddress
import secrets
import time

from flask import current_app, g, request

from db import get_db


def _now():
    return int(time.time())


def _h(value):
    return hashlib.sha256(value.encode("utf-8")).hexdigest()


def fingerprint():
    """(user-agent hash, network prefix) of the current request."""
    ua_hash = _h(request.headers.get("User-Agent", "")[:300])
    if not current_app.config["SESSION_BIND_IP"]:
        return ua_hash, ""
    ip = request.remote_addr or ""
    try:
        prefix = 24 if ipaddress.ip_address(ip).version == 4 else 64
        net = str(ipaddress.ip_network(f"{ip}/{prefix}", strict=False))
    except ValueError:
        net = ip
    return ua_hash, net


def log_event(event, user_id=None, detail=""):
    """Append to the security audit table and the application log."""
    db = get_db()
    ip = request.remote_addr or ""
    db.execute(
        "INSERT INTO security_events (ts, event, user_id, ip, detail) VALUES (?, ?, ?, ?, ?)",
        (_now(), event, user_id, ip, detail[:300]),
    )
    db.commit()
    current_app.logger.info("security event=%s user=%s ip=%s %s", event, user_id, ip, detail[:100])


def _far_apart(old_ip, new_ip):
    """True when two addresses are on clearly different networks (not just a DHCP renumbering)."""
    try:
        a, b = ipaddress.ip_address(old_ip), ipaddress.ip_address(new_ip)
    except ValueError:
        return False
    if a.version != b.version:
        return False  # dual-stack clients switch between IPv4 and IPv6 all the time
    prefix = 16 if a.version == 4 else 32
    return ipaddress.ip_network(f"{a}/{prefix}", strict=False) != ipaddress.ip_network(f"{b}/{prefix}", strict=False)


def _alert_user(user_id, old_ip, new_ip):
    from services import mailer  # local import: mailer is optional plumbing for this module
    user = get_db().execute("SELECT email FROM users WHERE id = ?", (user_id,)).fetchone()
    if user is None:
        return
    try:
        mailer.send_mail(
            user["email"], "SecureShop: unusual sign-in activity",
            "Your SecureShop session was just used from a very different network "
            f"(previously {old_ip}, now {new_ip}) within a few minutes.\n\n"
            "If you switched networks or turned on a VPN, you can ignore this. If not, open your "
            "Account page, choose 'Sign out all other devices' and change your password.\n")
    except mailer.MailError as exc:
        current_app.logger.error("travel alert email failed: %s", exc)


def check_travel(row, now):
    """Log IP changes on this session and flag impossible travel. Returns True to end the session."""
    ip = request.remote_addr or ""
    old = row["ip"]
    if not old or ip == old:
        return False
    db = get_db()
    db.execute("UPDATE sessions SET ip = ? WHERE id = ?", (ip, row["id"]))
    log_event("session_ip_changed", row["user_id"], f"session {row['id']}: {old} -> {ip}")
    cfg = current_app.config
    if not (_far_apart(old, ip) and now - row["last_seen"] <= cfg["TRAVEL_WINDOW"]):
        return False
    log_event("impossible_travel_suspected", row["user_id"],
              f"session {row['id']}: {old} -> {ip} after {now - row['last_seen']}s")
    if not row["travel_alerted"]:
        db.execute("UPDATE sessions SET travel_alerted = 1 WHERE id = ?", (row["id"],))
        db.commit()
        _alert_user(row["user_id"], old, ip)
    return cfg["TRAVEL_ACTION"] == "revoke"


def create(user_id):
    """Create a session for this client and return the raw token (shown to the browser once)."""
    cfg = current_app.config
    token = secrets.token_urlsafe(32)  # 256 bits of randomness
    ua_hash, net = fingerprint()
    now = _now()
    db = get_db()
    # Housekeeping: drop sessions that ended more than a day ago.
    db.execute("DELETE FROM sessions WHERE expires_at < ? OR (revoked = 1 AND last_seen < ?)",
               (now - 86400, now - 86400))
    db.execute(
        "INSERT INTO sessions (token_hash, user_id, ua_hash, net, created_at, last_seen,"
        " rotated_at, expires_at, ip) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)",
        (_h(token), user_id, ua_hash, net, now, now, now, now + cfg["AUTH_ABSOLUTE_TIMEOUT"],
         request.remote_addr or ""),
    )
    db.commit()
    return token


def revoke(session_id, reason):
    db = get_db()
    db.execute("UPDATE sessions SET revoked = 1, revoked_reason = ? WHERE id = ?", (reason, session_id))
    db.commit()


def revoke_all_for_user(user_id, except_id=None, reason="revoked"):
    db = get_db()
    db.execute(
        "UPDATE sessions SET revoked = 1, revoked_reason = ?"
        " WHERE user_id = ? AND revoked = 0 AND id != ?",
        (reason, user_id, except_id if except_id is not None else -1),
    )
    db.commit()


def list_active(user_id):
    return get_db().execute(
        "SELECT * FROM sessions WHERE user_id = ? AND revoked = 0 AND expires_at > ?"
        " ORDER BY last_seen DESC", (user_id, _now())).fetchall()


def load():
    """Return the valid session row for this request, or None.

    Side effects on flask.g: new_auth_token (a rotated token to send back),
    clear_auth_cookie (the browser's cookie is useless and should be dropped),
    session_ended (why a session was killed, for the user-facing message).
    """
    cfg = current_app.config
    token = request.cookies.get(cfg["AUTH_COOKIE_NAME"], "")
    if not token or len(token) > 128:
        return None

    now = _now()
    db = get_db()
    th = _h(token)
    row = db.execute("SELECT * FROM sessions WHERE token_hash = ?", (th,)).fetchone()
    via_previous = False
    if row is None:
        # A just-rotated token stays valid briefly so parallel requests don't log the user out.
        row = db.execute(
            "SELECT * FROM sessions WHERE prev_token_hash = ? AND rotated_at >= ?",
            (th, now - cfg["AUTH_ROTATE_GRACE"])).fetchone()
        via_previous = row is not None
    if row is None or row["revoked"]:
        g.clear_auth_cookie = True
        return None

    reason = None
    if now > row["expires_at"]:
        reason = "expired"
    elif now - row["last_seen"] > cfg["AUTH_IDLE_TIMEOUT"]:
        reason = "idle_timeout"
    else:
        ua_hash, net = fingerprint()
        if ua_hash != row["ua_hash"] or net != row["net"]:
            reason = "fingerprint_mismatch"

    if reason is None and check_travel(row, now):
        reason = "impossible_travel"

    if reason:
        revoke(row["id"], reason)
        if reason == "fingerprint_mismatch":
            log_event("session_hijack_suspected", row["user_id"],
                      f"session {row['id']} presented from a different client")
        g.session_ended = reason
        g.clear_auth_cookie = True
        return None

    if now - row["last_seen"] >= 60:
        db.execute("UPDATE sessions SET last_seen = ? WHERE id = ?", (now, row["id"]))
    if not via_previous and now - row["rotated_at"] >= cfg["AUTH_ROTATE_AFTER"]:
        new_token = secrets.token_urlsafe(32)
        db.execute(
            "UPDATE sessions SET prev_token_hash = token_hash, token_hash = ?, rotated_at = ?,"
            " last_seen = ? WHERE id = ?", (_h(new_token), now, now, row["id"]))
        g.new_auth_token = new_token
    db.commit()
    return row


def set_cookie(resp, token):
    cfg = current_app.config
    resp.set_cookie(
        cfg["AUTH_COOKIE_NAME"], token,
        max_age=cfg["AUTH_ABSOLUTE_TIMEOUT"],
        httponly=True,                      # not readable by JavaScript (blunts XSS theft)
        secure=cfg["SESSION_COOKIE_SECURE"],  # HTTPS only when deployed
        samesite="Strict",                  # never sent on cross-site requests
        path="/",
    )


def clear_cookie(resp):
    cfg = current_app.config
    resp.delete_cookie(cfg["AUTH_COOKIE_NAME"], path="/", httponly=True,
                       secure=cfg["SESSION_COOKIE_SECURE"], samesite="Strict")
