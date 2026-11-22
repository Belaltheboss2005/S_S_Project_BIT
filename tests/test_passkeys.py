"""Passkey (WebAuthn) MFA, driven by a software authenticator. Run: python tests/test_passkeys.py"""
import base64
import hashlib
import json
import os
import sqlite3
import struct

import cbor2
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec

import helpers
from helpers import Counter, full_login, last_code, make_app

t = Counter()
check = t.check
USER, PW = "user@secureshop.local", "User#12345"
OTHER, OTHER_PW = "admin@secureshop.local", "Admin#12345"
AJAX = {"X-Requested-With": "fetch"}
RP_ID, ORIGIN = "localhost", "http://localhost:5000"


def b64u(data):
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode()


class VirtualAuthenticator:
    """Minimal platform authenticator: ES256 key, 'none' attestation, UP+UV set."""

    def __init__(self):
        self.key = ec.generate_private_key(ec.SECP256R1())
        self.cred_id = os.urandom(32)
        self.counter = 0

    def _client_data(self, kind, challenge, origin):
        return json.dumps({"type": kind, "challenge": challenge, "origin": origin, "crossOrigin": False}).encode()

    def register(self, options, origin=ORIGIN, rp_id=RP_ID):
        nums = self.key.public_key().public_numbers()
        cose = cbor2.dumps({1: 2, 3: -7, -1: 1, -2: nums.x.to_bytes(32, "big"), -3: nums.y.to_bytes(32, "big")})
        auth_data = (hashlib.sha256(rp_id.encode()).digest() + bytes([0x45]) + struct.pack(">I", self.counter)
                     + b"\x00" * 16 + struct.pack(">H", len(self.cred_id)) + self.cred_id + cose)
        att = cbor2.dumps({"fmt": "none", "attStmt": {}, "authData": auth_data})
        return {"id": b64u(self.cred_id), "rawId": b64u(self.cred_id), "type": "public-key",
                "response": {"clientDataJSON": b64u(self._client_data("webauthn.create", options["challenge"], origin)),
                             "attestationObject": b64u(att), "transports": ["internal"]},
                "clientExtensionResults": {}}

    def assertion(self, options, origin=ORIGIN, rp_id=RP_ID, counter=None, key=None, cred_id=None):
        self.counter = counter if counter is not None else self.counter + 1
        auth_data = hashlib.sha256(rp_id.encode()).digest() + bytes([0x05]) + struct.pack(">I", self.counter)
        client = self._client_data("webauthn.get", options["challenge"], origin)
        sig = (key or self.key).sign(auth_data + hashlib.sha256(client).digest(), ec.ECDSA(hashes.SHA256()))
        cid = cred_id or self.cred_id
        return {"id": b64u(cid), "rawId": b64u(cid), "type": "public-key",
                "response": {"clientDataJSON": b64u(client), "authenticatorData": b64u(auth_data),
                             "signature": b64u(sig), "userHandle": None},
                "clientExtensionResults": {}}


def post(c, url, body=None, ajax=True):
    return c.post(url, json=body if body is not None else {}, headers=AJAX if ajax else {})


def row(app, sql, args=()):
    con = sqlite3.connect(app.db_path)
    con.row_factory = sqlite3.Row
    out = con.execute(sql, args).fetchall()
    con.commit()
    con.close()
    return out


def enrol_passkey(app, email=USER, pw=PW, authn=None):
    """First login -> choose passkey -> email proof -> register. Returns (client, authenticator)."""
    authn = authn or VirtualAuthenticator()
    c = app.test_client()
    c.post("/login", data={"email": email, "password": pw})
    c.post("/mfa/setup/start", data={"method": "passkey"})
    c.post("/mfa/setup/confirm", data={"code": last_code(app, email)})
    opts = post(c, "/mfa/passkey/register/options").get_json()
    r = post(c, "/mfa/passkey/register/verify", authn.register(opts))
    return c, authn, opts, r


# 1. enrolment ----------------------------------------------------------------------------------
app = make_app()
c, authn, opts, r = enrol_passkey(app)
check("registration options ask for user verification", opts["authenticatorSelection"]["userVerification"] == "required")
check("options carry the configured RP id", opts["rp"]["id"] == RP_ID)
check("options never contain the email as user handle", USER not in json.dumps(opts["user"]["id"]))
check("registration verifies and returns a redirect target", r.status_code == 200 and r.get_json()["next"] == "/")
check("user is logged in after registering", c.get("/orders").status_code == 200)
u = row(app, "SELECT mfa_method FROM users WHERE email=?", (USER,))[0]
check("method saved as passkey", u["mfa_method"] == "passkey")
pk = row(app, "SELECT * FROM passkeys")
check("only the PUBLIC key is stored", len(pk) == 1 and pk[0]["public_key"] and b"PRIVATE" not in bytes(pk[0]["public_key"]))

# 2. login with the passkey ---------------------------------------------------------------------------
c2 = app.test_client()
c2.post("/login", data={"email": USER, "password": PW})
check("passkey user gets the passkey page (no email code sent)",
      b"Use your passkey" in c2.get("/mfa/").data and len(app.extensions["outbox"]) == 1)
check("password step alone is not a login", c2.get("/orders").status_code == 302)
check("endpoint without the fetch header is refused", post(c2, "/mfa/passkey/auth/options", ajax=False).status_code == 400)
check("endpoint refuses non-JSON", c2.post("/mfa/passkey/auth/options", data="x", headers=AJAX).status_code == 400)
a_opts = post(c2, "/mfa/passkey/auth/options").get_json()
with c2.session_transaction() as state:
    check("WebAuthn challenge is not stored in the browser session", "wa_challenge" not in state)
server_challenge = row(app, "SELECT webauthn_challenge, webauthn_purpose FROM auth_challenges WHERE kind='login'")[0]
check("WebAuthn challenge is bound to the server-side MFA challenge",
      server_challenge["webauthn_purpose"] == "auth"
      and server_challenge["webauthn_challenge"] == a_opts["challenge"])
check("auth options list only this user's credential", len(a_opts["allowCredentials"]) == 1)
good = authn.assertion(a_opts)
r = post(c2, "/mfa/passkey/auth/verify", good)
check("valid assertion logs in", r.status_code == 200 and c2.get("/orders").status_code == 200)
check("sign counter was stored", row(app, "SELECT sign_count FROM passkeys")[0]["sign_count"] == authn.counter)

# 3. replay of the same signed response ---------------------------------------------------------------------
c3 = app.test_client()
c3.post("/login", data={"email": USER, "password": PW})
post(c3, "/mfa/passkey/auth/options")
r = post(c3, "/mfa/passkey/auth/verify", good)  # old assertion, new challenge
r_replay = post(c3, "/mfa/passkey/auth/verify", good)
check("replaying an old assertion fails and consumes its challenge",
      r.status_code == 400 and r_replay.status_code == 400 and c3.get("/orders").status_code == 302)

# 4. each way an assertion can be wrong ----------------------------------------------------------------------------
def attempt(label, **kw):
    cl = app.test_client()
    cl.post("/login", data={"email": USER, "password": PW})
    o = post(cl, "/mfa/passkey/auth/options").get_json()
    r = post(cl, "/mfa/passkey/auth/verify", authn.assertion(o, **kw))
    check(label, r.status_code in (400, 429) and cl.get("/orders").status_code == 302)

attempt("assertion from the wrong origin (phishing site) is rejected", origin="https://evil.example")
attempt("assertion for the wrong relying party is rejected", rp_id="evil.example")
attempt("assertion signed by a different key is rejected", key=ec.generate_private_key(ec.SECP256R1()))
attempt("assertion for an unknown credential is rejected", cred_id=os.urandom(32))
attempt("non-increasing sign counter (cloned authenticator) is rejected", counter=1)
cl = app.test_client()
cl.post("/login", data={"email": USER, "password": PW})
r = post(cl, "/mfa/passkey/auth/verify", authn.assertion({"challenge": b64u(os.urandom(32))}))
check("verify without first requesting a challenge fails", r.status_code == 400)

# 5. a passkey belonging to another account is useless here ------------------------------------------------------------
c_other, other_authn, _, _ = enrol_passkey(app, OTHER, OTHER_PW)
cl = app.test_client()
cl.post("/login", data={"email": USER, "password": PW})
o = post(cl, "/mfa/passkey/auth/options").get_json()
r = post(cl, "/mfa/passkey/auth/verify", other_authn.assertion(o))
check("another user's valid passkey cannot satisfy my second factor", r.status_code == 400 and cl.get("/orders").status_code == 302)

# 6. password-only attacker cannot register their own passkey -------------------------------------------------------------
atk = app.test_client()
atk.post("/login", data={"email": USER, "password": PW})
check("registration options refused while MFA already set", post(atk, "/mfa/passkey/register/options").status_code == 403)
check("registration verify refused too", post(atk, "/mfa/passkey/register/verify", VirtualAuthenticator().register({"challenge": b64u(b"x" * 32)})).status_code == 400)
check("attacker still not logged in", atk.get("/orders").status_code == 302)

# 7. bad registrations -----------------------------------------------------------------------------------------------------
app2 = make_app()
def reg_attempt(label, **kw):
    cl = app2.test_client()
    cl.post("/login", data={"email": USER, "password": PW})
    cl.post("/mfa/setup/start", data={"method": "passkey"})
    cl.post("/mfa/setup/confirm", data={"code": last_code(app2, USER)})
    o = post(cl, "/mfa/passkey/register/options").get_json()
    r = post(cl, "/mfa/passkey/register/verify", VirtualAuthenticator().register(o, **kw))
    check(label, r.status_code == 400 and cl.get("/orders").status_code == 302)
reg_attempt("registration from the wrong origin is rejected", origin="https://evil.example")
reg_attempt("registration for the wrong RP id is rejected", rp_id="evil.example")

# 8. switching from passkey to email deletes the passkeys ---------------------------------------------------------------------
app3 = make_app()
c, authn, _, _ = enrol_passkey(app3)
c_second = app3.test_client()
c_second.post("/login", data={"email": USER, "password": PW})
o = post(c_second, "/mfa/passkey/auth/options").get_json()
post(c_second, "/mfa/passkey/auth/verify", authn.assertion(o))
check("two live sessions before switching", c_second.get("/orders").status_code == 200)
c.post("/mfa/switch", data={"method": "email", "password": PW})
c.post("/mfa/setup/confirm", data={"code": last_code(app3, USER)})
check("method is email after switching", row(app3, "SELECT mfa_method FROM users WHERE email = ?", (USER,))[0]["mfa_method"] == "email")
check("old passkeys are deleted", row(app3, "SELECT COUNT(*) c FROM passkeys")[0]["c"] == 0)
check("other sessions were signed out by the change", c_second.get("/orders").status_code == 302)
check("current session survives", c.get("/orders").status_code == 200)

# 9. CSP lets our own script run and nothing else ---------------------------------------------------------------------------------
page = app3.test_client()
app4 = make_app()
enrol_passkey(app4)
pg = app4.test_client()
pg.post("/login", data={"email": USER, "password": PW})
resp = pg.get("/mfa/")
html = resp.get_data(as_text=True)
check("passkey page loads the JS from our own origin", 'src="/static/js/passkey.js"' in html)
check("passkey page has exactly one script tag and it has a src", html.count("<script") == 1 and "<script>" not in html)
check("CSP forbids inline and third-party script", "script-src 'self'" in resp.headers["Content-Security-Policy"]
      and "unsafe-inline" not in resp.headers["Content-Security-Policy"])

t.finish()
