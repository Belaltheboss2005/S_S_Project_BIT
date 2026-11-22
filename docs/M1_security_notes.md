# M1 security notes: identity, sessions, crypto and HTTPS

Owner: M1. This file records the design of the M1 defences, the randomness and key inventory,
and the deployment profile. Use it as the source for the M1 rows of the Security Coverage Matrix
and the identity chapter of the Security Design Report.

Evidence for every claim below is in `tests/test_m1_hardening.py` (108 checks), plus the older
suites listed in the README.

---

## 1. Defences added in this round

| # | Attack | Root cause it addresses | Defence | Code | Evidence |
|---|---|---|---|---|---|
| M1-1 | Cross-Site Request Forgery | Browsers attach cookies to cross-site requests; SameSite=Strict covered only the login cookie, not the pending-MFA state (Lax Flask session) | Per-session 256-bit synchronizer token on every POST form and the passkey JSON API, checked before any view runs. Requests with a foreign or `null` `Origin` are also refused with explanatory HTML/JSON errors. Token rotated at login and logout. | `identity/csrf.py`, every template form, `static/js/passkey.js` | `test_m1_hardening.py` §1, §9 |
| M1-2 | Online password guessing, credential stuffing, password spraying | Unlimited password attempts | Per-email lock: 5 failures since the last correct password, within 15 min. Per-IP limit: 20 failures in 15 min, any account; a correct password does not reset this spray counter. Checked *before* the password, keyed on the submitted email so unknown addresses lock the same way. Temporary only. Registration capped at 10 per IP per window. | `identity/throttle.py`, `identity/auth.py` | §2, §9 |
| M1-3 | Weak, common or breached passwords | Only an 8-character minimum | NIST 800-63B / ASVS 2.1: 12–128 characters, no composition rules; rejects repeats and keyboard runs, passwords containing the email name, username or site name, a built-in common list, and Have I Been Pwned matches (k-anonymity). Overlong login passwords/emails are not accepted by truncation. | `identity/passwords.py`, `identity/auth.py` | §3, §9, including proof that only 5 hex characters of the SHA-1 leave the server |
| M1-4 | Account enumeration | Register said "already registered"; unknown-email logins skipped the hash and answered faster | A taken address gets a decoy flow identical to a real sign-up: same redirect, same pages, codes always fail; its masked address comes from the visitor's input, not account state. The real owner gets a notice instead of a code, at most one per hour. Unknown emails at login are checked against a dummy hash. Forgot-password answers identically. | `identity/auth.py`, `identity/mfa.py` (decoy), `identity/reset.py` | §4, §6, §9 |
| M1-5 | Lockout after losing the passkey; social engineering of the help desk | No backup factor | 10 one-time recovery codes (about 49 bits each, `secrets`), shown once and stored with the configured salted password hash (scrypt when available, PBKDF2-SHA256 fallback). Usable instead of the second factor; burned atomically; owner emailed on use. Generating codes requires the password. | `identity/recovery.py`, `identity/mfa.py`, `templates/recovery_codes.html` | §5 |
| M1-6 | Password-reset takeover | No reset existed; a naive email-only reset would let a mailbox thief take the account | Reset needs an emailed code **and** a recovery code. No recovery codes means no self-service reset: contact support for an identity check. A reset revokes all sessions, codes, and pending MFA logins, emails the owner, and does not log anyone in. Password changes also invalidate pending MFA logins. | `identity/reset.py`, `identity/account.py`, `identity/auth.py`, `identity/google_login.py` | §6, §9 |
| M1-7 | Stolen session used from elsewhere ("impossible travel") | IP binding is off by default, so IP moves were invisible | Every IP change in a session is logged. A jump to a different /16 (IPv4) or /32 (IPv6) within 10 minutes is logged as `impossible_travel_suspected`, and the user is emailed once per session. `TRAVEL_ACTION=revoke` also ends the session. | `identity/sessions.py` | §7 |
| M1-8 | Insecure deployment (debug, plaintext cookies, console mail, localhost WebAuthn) | Unsafe settings were only documented, not enforced | `APP_ENV=production` refuses to start unless `SECRET_KEY` is from the environment and at least 32 characters, cookies are Secure, the WebAuthn origin is https on a real domain, SMTP is set (not `none`), CSRF is on and debug is off | `config.py` `validate_production`, `app.py` | §8: startup refused; safe config starts; HSTS sent; `__Host-sid` cookie is Secure, HttpOnly, SameSite=Strict |

### Trade-offs to explain in Q&A

- **Lockout as a denial-of-service.** An attacker can lock a victim's email for 15 minutes by
  failing on purpose. We accept this because the lock is temporary, Google sign-in still works,
  and the alternative (no lock) allows unlimited guessing. The per-IP limit means one machine
  cannot lock many accounts quickly.
- **Breach check fails open.** If HIBP is unreachable, sign-up continues and a warning is logged.
  The length, common-list and personal-info rules still apply. Failing closed would let an outside
  outage block all registrations.
- **Impossible travel is a heuristic.** Without a GeoIP database we compare network prefixes, not
  distances. A VPN toggle trips it, and two far-apart cities on the same /16 would not. That is
  why the default action is *alert*, not *revoke*. Upgrade path: MaxMind GeoLite2 plus a speed
  check (distance divided by time).
- **CSRF is off in most test suites.** The older suites post forms with a bare test client;
  `create_app` disables CSRF when `TESTING` is set and the suite did not ask for it (Flask-WTF's
  standard practice). `test_m1_hardening.py` turns it on and attacks it, and production refuses
  to start without it.
- **Passkey switch needs only the password.** A logged-in user who re-enters the password can
  register a passkey without an email code. The session already passed MFA less than 8 hours ago,
  so this is a step-up re-authentication, not a single factor.

---

## 2. Randomness sources

Every security-relevant random value comes from Python's `secrets` module, which reads the
operating system's CSPRNG (`BCryptGenRandom` on Windows, `getrandom()`/`/dev/urandom` on Linux).
The `random` module is not used anywhere in the secure app. `test_injection_xss.py`'s scan
excludes `naive/`, which may use it.

| Value | Call | Entropy | File |
|---|---|---|---|
| Login session token | `secrets.token_urlsafe(32)` | 256 bits | `identity/sessions.py` |
| Rotated session token | `secrets.token_urlsafe(32)` | 256 bits | `identity/sessions.py` |
| CSRF token | `secrets.token_urlsafe(32)` | 256 bits | `identity/csrf.py` |
| Email one-time code | `secrets.randbelow(1_000_000)` | ~20 bits; safe because of 5 tries per code, 10-minute life and 10 failures per 15 minutes per account | `identity/mfa.py` |
| Recovery codes | `secrets.choice` over 31 symbols × 10 | ~49.5 bits each | `identity/recovery.py` |
| OAuth `state`, `nonce` | `secrets.token_urlsafe(32)` | 256 bits each | `identity/google_login.py` |
| PKCE verifier | `secrets.token_urlsafe(64)` | 512 bits | `identity/google_login.py` |
| Unusable password for Google-only accounts | `secrets.token_urlsafe(48)` | 384 bits | `identity/google_login.py` |
| Dev-only `SECRET_KEY` fallback | `secrets.token_hex(32)` | 256 bits | `config.py` |
| WebAuthn challenges | generated by `py_webauthn` (`secrets.token_bytes`); stored server-side and consumed once | 512 bits | `identity/passkeys.py`, `identity/challenges.py` |
| Newsletter coupon | `secrets.token_hex(16)` | 128 bits | `commerce/marketing.py` |

## 3. Keys and secrets

| Secret | Where it lives | Used for | Handling |
|---|---|---|---|
| `SECRET_KEY` | Environment or git-ignored `.env`; never in source | Signs the Flask session cookie (itsdangerous HMAC); master key for derived sub-keys | Required in production (≥32 characters, startup check). In dev a random key per process means restarts sign everyone out, which is acceptable. Rotation: change it and restart; all Flask sessions, pending MFA states and outstanding email codes become invalid; login sessions in the DB stay valid. |
| Email-code HMAC key | Derived at runtime: `HMAC-SHA256(SECRET_KEY, "secureshop/email-code/v1")` | HMAC of each 6-digit code before storage | Key separation: a weakness in one use of the master key does not spill into the other. The code itself is never stored. |
| `SMTP_PASSWORD` (Gmail App Password) | Environment or `.env` | SMTP AUTH | Sent only after STARTTLS or SSL with certificate and hostname verified; never logged; revocable on Google's page |
| `GOOGLE_CLIENT_SECRET` | Environment or `.env` | OAuth code exchange | Sent only to Google's fixed HTTPS token endpoint |
| User passwords | DB `users.password_hash` | Login | Werkzeug scrypt when `hashlib.scrypt` is available; otherwise PBKDF2-SHA256 with 600,000 iterations. Both are salted; plaintext is never stored or logged. |
| Recovery codes | DB `recovery_codes.code_hash` | Backup factor | Same salted Werkzeug hash selection as passwords; single use |
| Session tokens | Browser cookie (raw); DB (SHA-256) | Authentication | A DB leak gives no usable cookies. Plain SHA-256 is enough because tokens carry 256 bits of entropy, so brute force is not feasible. |
| Passkey private keys | User's device only | WebAuthn | Server stores only the public key |

## 4. Review of every crypto call

| Call | Verdict |
|---|---|
| `generate_password_hash` / `check_password_hash` (`identity/password_hash.py`) | OK. Uses salted scrypt (n=2^15, r=8, p=1) when supported; falls back to salted PBKDF2-SHA256 (600,000 iterations) on Python builds without `hashlib.scrypt`. Used for passwords, recovery codes and the timing-equaliser dummy hash. |
| `hashlib.sha256` for session tokens, user-agent fingerprint, PKCE S256 | OK. Inputs are high-entropy or not secret. PKCE S256 is required by RFC 7636. |
| `hmac.new(..., sha256)` for email codes | OK. Now uses a derived sub-key (changed in this round). |
| `hmac.compare_digest` for email codes, CSRF token, OAuth state and nonce | OK. Constant-time comparison. |
| `hashlib.sha1` in `passwords.breached_count` | OK. Required by the HIBP range API; used as a lookup prefix, not to protect anything. |
| `ssl.create_default_context()` in the mailer | OK. Verifies certificate and hostname, TLS before AUTH. |
| `google.oauth2.id_token.verify_oauth2_token` | OK. Checks signature, audience and expiry; we also check `iss`, `nonce` and `email_verified`. |
| `py_webauthn` `verify_*_response` | OK. Expected origin and RP ID pinned; user verification required; sign-count clone detection. |
| Passkey user handle `sha256("secureshop-user-handle-" + id)` (M3) | Recommend change. Deterministic and unsalted: anyone who sees a handle can recover the numeric user id. WebAuthn §14.6.1 recommends 64 random bytes stored per user. Low risk; for M3. |
| Newsletter coupon `secrets.token_hex(4)` (M3) | Resolved in M3: codes now use 128 random bits, and invalid attempts are recorded and rate-limited per IP. |

## 5. Email one-time code lifetime

The README's "confirmation-link expiry" item does not apply: there is no confirmation link. The
first emailed code is the email confirmation. Its controls:

- 10-minute lifetime (`EMAIL_CODE_TTL`), shown in the email and on the page;
- single use: burned on success, and after 5 wrong tries (`EMAIL_CODE_MAX_ATTEMPTS`);
- issuing a new code voids the previous one; at most one new code per 30 seconds;
- only an HMAC of the code is stored; a mail failure deletes the code it created;
- 10 failed second-factor attempts per account per 15 minutes lock the MFA step;
- the same code machinery, with purpose `reset`, serves the password reset.

## 6. HTTPS deployment profile

Production runs behind a TLS-terminating reverse proxy (nginx, Caddy or a platform load
balancer), with the app on `waitress` or `gunicorn`, never the Flask dev server. Set:

```ini
APP_ENV=production
SECRET_KEY=<python -c "import secrets; print(secrets.token_hex(32))">
SESSION_COOKIE_SECURE=1          # Secure cookies, __Host-sid, HSTS
BEHIND_PROXY=1                   # trust exactly one X-Forwarded-For hop (your proxy)
WEBAUTHN_RP_ID=shop.example.com
WEBAUTHN_ORIGIN=https://shop.example.com
GOOGLE_REDIRECT_URI=https://shop.example.com/auth/google/callback
SMTP_HOST=smtp.gmail.com
SMTP_PORT=587
SMTP_SECURITY=starttls
SMTP_USER=...
SMTP_PASSWORD=...
```

With `APP_ENV=production`, `create_app` raises at startup and lists every missing item. It
never runs half-configured.

Also for production: do **not** run `flask init-db`, which seeds the demo accounts with
published passwords. Create the admin by hand, or delete both seeded accounts.

**Trying the HTTPS profile locally:** `python app.py --https` serves `https://localhost:5000`
with a throw-away self-signed certificate (Werkzeug `adhoc`, needs `pyOpenSSL`, already
installed). Put `SESSION_COOKIE_SECURE=1` and `WEBAUTHN_ORIGIN=https://localhost:5000` in `.env`
first, and accept the browser warning once.

> Warning: the HSTS header includes `includeSubDomains`. Your browser will then insist on HTTPS
> for **every** `localhost` port for a year. Clear it at `chrome://net-internals/#hsts` (delete
> domain `localhost`) when you finish testing.

## 7. What is still open for M1

- Naive-vs-defended demos for each row above (attack shown on port 5001, failing on 5000), with
  saved requests and responses as evidence.
- Matrix rows: copy section 1 into the team's Security Coverage Matrix.

## 8. Logic bugs found in review and fixed

The regressions are covered by section 9 of `tests/test_m1_hardening.py`.

| # | Bug | Effect | Fix |
|---|---|---|---|
| L1 | The per-email failure counter never restarted after a correct password | Earlier typos could lock out a user who later entered the right password | Failures count only after the latest `login_password_ok` event for that email. The per-IP spray counter deliberately does not reset. |
| L2 | Login silently truncated overlong credentials | A correct maximum-length password followed by extra characters could still authenticate | Reject overlong input while hashing only a bounded slice, keeping input handling bounded and preserving the password-hash work. |
| L3 | The registration decoy masked the owner's email and showed `***` for disabled accounts | Registration behavior could reveal account state | Store and display a masked form of the address the visitor entered, not the owner's email. |
| L4 | A pending login challenge survived password changes or resets | Someone with an old password could finish a second-factor step after the credential changed | Delete the user's pending login rows from `auth_challenges` in the same transaction as the password change. This keeps M3's server-side challenge design; no password stamp or schema change is needed. The same invalidation applies to unconfirmed-account re-registration and Google takeover. |
| L5 | A stale or missing CSRF token gave only a generic 400 | Users could not tell whether to reload the page or whether a cross-site request was blocked | Return explanatory HTML for forms and JSON errors for API requests while retaining HTTP 400. |
| T1 | `tests.helpers.make_app` allowed `.env` deployment settings to leak into tests | HTTPS cookies, WebAuthn origins, or production settings could make local tests fail or behave inconsistently | Pin deployment-dependent settings to development defaults; tests that need production settings supply them explicitly. |

The M3 database migration already uses complete constant SQL statements for schema upgrades and preserves existing rows. The M1 branch's SQL-scan fix is retained without replacing M3's broader migration logic.
