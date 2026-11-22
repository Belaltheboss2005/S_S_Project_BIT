"""Passkey (WebAuthn) registration and verification. Owner: Member 3.

Cryptography is delegated to the `webauthn` library (py_webauthn); this module only does the
application logic: who may register, challenge handling, credential storage, sign-count tracking.
The private key never leaves the user's device, so the server stores only the public key.
"""
import hashlib
import time

from flask import Blueprint, abort, current_app, jsonify, request, url_for
from webauthn import (generate_authentication_options, generate_registration_options,
                      options_to_json, verify_authentication_response,
                      verify_registration_response)
from webauthn.helpers import base64url_to_bytes, bytes_to_base64url
from webauthn.helpers.structs import (AuthenticatorSelectionCriteria, PublicKeyCredentialDescriptor,
                                      ResidentKeyRequirement, UserVerificationRequirement)

from identity import challenges, mfa, sessions
from db import get_db

bp = Blueprint("passkeys", __name__, url_prefix="/mfa/passkey")

CHALLENGE_TTL = 300  # seconds the browser has to answer a challenge


def _json_only():
    """CSRF guard for the JSON API: a cross-site page cannot send this header without a CORS
    preflight, which we never grant."""
    if not request.is_json or request.headers.get("X-Requested-With") != "fetch":
        abort(400)


def _error(message, status=400):
    return jsonify(error=message), status


def _store_challenge(challenge, purpose, kind):
    return challenges.store_webauthn(kind, bytes_to_base64url(challenge), purpose)


def _take_challenge(purpose, kind):
    """Challenges are stored server-side and consumed whether or not verification succeeds."""
    data = challenges.take_webauthn(kind, purpose, CHALLENGE_TTL)
    return base64url_to_bytes(data) if data else None


def _user_handle(user_id):
    # Opaque, stable, contains no personal data.
    return hashlib.sha256(f"secureshop-user-handle-{user_id}".encode()).digest()


# ------------------------------------------------------------------ registration
@bp.route("/register/options", methods=["POST"])
def register_options():
    _json_only()
    user, kind = mfa.can_register_passkey()
    if user is None:
        return _error("Not allowed", 403)
    cfg = current_app.config
    existing = get_db().execute("SELECT credential_id FROM passkeys WHERE user_id = ?", (user["id"],)).fetchall()
    options = generate_registration_options(
        rp_id=cfg["WEBAUTHN_RP_ID"],
        rp_name=cfg["WEBAUTHN_RP_NAME"],
        user_id=_user_handle(user["id"]),
        user_name=user["email"],
        user_display_name=user["username"],
        exclude_credentials=[PublicKeyCredentialDescriptor(id=base64url_to_bytes(r["credential_id"]))
                             for r in existing],
        authenticator_selection=AuthenticatorSelectionCriteria(
            resident_key=ResidentKeyRequirement.DISCOURAGED,
            user_verification=UserVerificationRequirement.REQUIRED),  # PIN/biometric, not just touch
    )
    if not _store_challenge(options.challenge, "register", kind):
        return _error("Registration expired. Please start again.", 400)
    return current_app.response_class(options_to_json(options), mimetype="application/json")


@bp.route("/register/verify", methods=["POST"])
def register_verify():
    _json_only()
    user, kind = mfa.can_register_passkey()
    challenge = _take_challenge("register", kind) if user is not None else None
    if user is None or challenge is None:
        return _error("Registration expired. Please start again.", 400)
    cfg = current_app.config
    try:
        verified = verify_registration_response(
            credential=request.get_json(),
            expected_challenge=challenge,
            expected_rp_id=cfg["WEBAUTHN_RP_ID"],
            expected_origin=cfg["WEBAUTHN_ORIGIN"],
            require_user_verification=True,
        )
    except Exception:
        sessions.log_event("passkey_register_failed", user["id"])
        return _error("Could not verify this passkey. Please try again.")

    db = get_db()
    credential_id = bytes_to_base64url(verified.credential_id)
    if db.execute("SELECT 1 FROM passkeys WHERE credential_id = ?", (credential_id,)).fetchone():
        return _error("This passkey is already registered.")
    db.execute(
        "INSERT INTO passkeys (user_id, credential_id, public_key, sign_count, created_at)"
        " VALUES (?, ?, ?, ?, ?)",
        (user["id"], credential_id, verified.credential_public_key, verified.sign_count, int(time.time())))
    db.commit()
    return jsonify(next=mfa.finalize_setup(user, kind, "passkey"))


# ------------------------------------------------------------------ login (second factor)
def _login_actor():
    user, kind = mfa.actor()
    if user is None or kind != "login" or user["mfa_method"] != "passkey":
        return None
    return user


@bp.route("/auth/options", methods=["POST"])
def auth_options():
    _json_only()
    user = _login_actor()
    if user is None:
        return _error("Not allowed", 403)
    if mfa.locked_out(user["id"]):
        return _error("Too many failed attempts. Please try again in 15 minutes.", 429)
    rows = get_db().execute("SELECT credential_id FROM passkeys WHERE user_id = ?", (user["id"],)).fetchall()
    options = generate_authentication_options(
        rp_id=current_app.config["WEBAUTHN_RP_ID"],
        allow_credentials=[PublicKeyCredentialDescriptor(id=base64url_to_bytes(r["credential_id"])) for r in rows],
        user_verification=UserVerificationRequirement.REQUIRED,
    )
    if not _store_challenge(options.challenge, "auth", "login"):
        return _error("Sign-in expired. Please start again.", 400)
    return current_app.response_class(options_to_json(options), mimetype="application/json")


@bp.route("/auth/verify", methods=["POST"])
def auth_verify():
    _json_only()
    user = _login_actor()
    challenge = _take_challenge("auth", "login")
    if user is None or challenge is None:
        return _error("Sign-in expired. Please start again.", 400)
    if mfa.locked_out(user["id"]):
        return _error("Too many failed attempts. Please try again in 15 minutes.", 429)

    data = request.get_json()
    cred_id = data.get("id") if isinstance(data, dict) else None
    db = get_db()
    # The credential must belong to THIS user: a valid passkey for another account is useless here.
    row = db.execute("SELECT * FROM passkeys WHERE credential_id = ? AND user_id = ?",
                     (cred_id if isinstance(cred_id, str) else "", user["id"])).fetchone()
    cfg = current_app.config
    try:
        if row is None:
            raise ValueError("unknown credential")
        verified = verify_authentication_response(
            credential=data,
            expected_challenge=challenge,
            expected_rp_id=cfg["WEBAUTHN_RP_ID"],
            expected_origin=cfg["WEBAUTHN_ORIGIN"],
            credential_public_key=bytes(row["public_key"]),
            credential_current_sign_count=row["sign_count"],
            require_user_verification=True,
        )
    except Exception:
        # Includes a sign count that did not increase (a possible cloned authenticator).
        mfa.record_failure(user, "passkey")
        return _error("Passkey verification failed.")

    db.execute("UPDATE passkeys SET sign_count = ?, last_used = ? WHERE id = ?",
               (verified.new_sign_count, int(time.time()), row["id"]))
    db.commit()
    return jsonify(next=mfa.complete_login(user, "password+passkey"))
