# SecureShop

**CET431 Software Security â€” Fall 2026.** A small Flask + SQLite e-commerce site where both the features and the defences are graded.

| | |
|---|---|
| Secure app | `python app.py` â†’ <http://localhost:5000> |
| Naive (vulnerable) demo | `python naive/app.py` â†’ <http://127.0.0.1:5001> |
| Tests | 448 checks across 9 suites, all passing |
| Branch | `feat/m1-hardening` â€” security hardening, tests, and documentation; not yet merged |
| Current state | Features + core defences + M1 hardening working; Coverage Matrix, naive demos and reports still to finish |

> **Read this first:** section **7. Work left â€” team checklist** is the action list for the team. Every completed item needs a Coverage Matrix row, a naive-vs-defended demo and evidence before it can be ticked.

### Recent changes â€” M1 hardening (branch `feat/m1-hardening`)

All M1 items from section 7.2 are implemented and tested (109 checks, including logic-bug regressions). Details, trade-offs and the crypto review are in **[`docs/M1_security_notes.md`](docs/M1_security_notes.md)**.

| Change | What users and testers will notice |
|---|---|
| **CSRF protection** | Every form carries a hidden `csrf_token`; a POST without it (or from another site) gets **400**. Tools such as Burp/curl must send the token from the page. |
| **Login lockout** | 5 wrong passwords for one email, or 20 from one IP, block the password step for 15 minutes (**429**). |
| **Password policy** | New and changed passwords: 12â€“128 characters, not common, not containing your email name/username/site name, not found in known breaches. Seeded demo passwords are unchanged. |
| **No account enumeration** | Registering a taken email no longer says "already registered": it shows the normal next page, but no code works and the owner is emailed a notice. |
| **Recovery codes** | Account page â†’ *Create recovery codes* (needs your password). 10 single-use codes, shown once; usable instead of the passkey/email code. |
| **Forgot password** | Login page â†’ *Forgot your password?* Needs an emailed code **and** a recovery code. Without recovery codes: contact support. |
| **Impossible travel** | IP changes inside a session are logged; a jump to a distant network within 10 minutes is flagged and the user is emailed. |
| **Production profile** | `APP_ENV=production` refuses to start with an unsafe config; `python app.py --https` tests HTTPS locally. |

> **After pulling this branch:** just restart `python app.py`. Existing databases are upgraded automatically on startup and keep their data (see *Existing database schema upgrades* in section 2).

---

## Contents

1. [At a glance](#1-at-a-glance)
2. [Quick start](#2-quick-start)
3. [Test accounts and login flow](#3-test-accounts-and-login-flow)
4. [Project layout and architecture](#4-project-layout-and-architecture)
5. [Features â€” done](#5-features--done)
6. [Security coverage â€” done](#6-security-coverage--done)
7. [Work left â€” team checklist](#7-work-left--team-checklist)
8. [Course deliverables and deadlines](#8-course-deliverables-and-deadlines)
9. [Design decisions and trade-offs](#9-design-decisions-and-trade-offs)
10. [Tests](#10-tests)
11. [Team workflow](#11-team-workflow)
12. [Credits](#12-credits)

---

## 1. At a glance

| Area | Status | Notes |
|---|---|---|
| Required features | âœ… Done | All 8 items from brief Â§2 work end to end |
| Core security | âœ… / ðŸŸ¡ | SQLi, XSS, CSRF, sessions, MFA, OAuth, pricing, lockout, password policy, enumeration are defended; see section 6 |
| Automated tests | âœ… Done | 448 passing across 9 suites (the `db.py:51` scan failure is fixed: the migration uses constant ALTER statements) |
| Naive vulnerable twin | âœ… Done | `naive/` app on port 5001, excluded from secure scans |
| Git repository | ðŸŸ¡ In progress | Repository and `feat/m1-hardening` branch exist; meaningful commits and PR reviews from every member still needed |
| Security Coverage Matrix | Partial | `docs/security_coverage_matrix.md` maps current topics and marks open M3/M4 work |
| Reports and Red/Blue exercise | âŒ Not done | Required for Phase 2 |
| Team split | âš ï¸ Needs fixing | Brief requires 6 members (3 Red / 3 Blue); `TIMELINE.md` currently names M1â€“M4 |

---

## 2. Quick start

```bash
python -m venv venv
# Windows: venv\Scripts\activate   |   macOS/Linux: source venv/bin/activate
pip install -r requirements.txt
python app.py                       # creates instance/secureshop.db on first run
```

Open **<http://localhost:5000>**, not `127.0.0.1` â€” WebAuthn/passkeys refuse an IP address as the site identity.

`schema.sql` is the fresh-database blueprint. **Do not run `init-db` on a database with data to apply a schema change**: the script drops and recreates tables. The app applies the additive auth-schema upgrades described below on startup.

To deliberately reset and reseed a disposable database:

```bash
flask --app app init-db
```

Try the HTTPS profile locally (self-signed certificate; see `docs/M1_security_notes.md` Â§6 first):

```bash
python app.py --https                # https://localhost:5000
```

### Existing database schema upgrades

The secure database schema includes the session IP/travel-alert fields, the `recovery_codes` table and the `reset` email-code purpose. Older local SQLite files may predate those definitions: during sign-in, that produced `sessions has no column named ip`, the account page reported `no such table: recovery_codes`, and *Forgot password* failed with `CHECK constraint failed: purpose IN ('login', 'setup')`.

The root cause was a stale database file, not a missing definition in `schema.sql`. On startup, `app.py` now calls the `db.migrate_auth_schema()` migration. It:

- adds missing `sessions` columns (`revoked_reason`, `ip`, `travel_alerted`);
- creates `recovery_codes` and the `security_events(event, ts)` index if absent;
- rebuilds `email_codes` when its CHECK constraint predates the `reset` purpose (SQLite cannot alter a CHECK in place), copying every row.

It keeps existing rows, runs in one transaction, and is safe to run on every startup. It is not a general migration system for arbitrary future schema changes.

Run the vulnerable demo separately (own database, own port):

```bash
python naive/app.py                 # http://127.0.0.1:5001
```

### 2.1 Settings

Copy `.env.example` to **`.env` in the project root**. `config.py` loads it automatically; real environment variables win. `.env` is git-ignored and must never be committed. Everything is optional for local development.

| Variable | Default | Purpose |
|---|---|---|
| `SECRET_KEY` | random per start | Signs the cart/flash cookie and keys the email-code HMAC. **Set a fixed value in production.** |
| `DATABASE` | `instance/secureshop.db` | SQLite file path |
| `SESSION_COOKIE_SECURE` | `0` | Set `1` behind HTTPS: `Secure` flag, `__Host-sid` name, HSTS header |
| `SESSION_BIND_IP` | `0` | `1` binds a session to /24 IPv4 or /64 IPv6. Off by default; see section 9 |
| `BEHIND_PROXY` | unset | `1` trusts one `X-Forwarded-For` hop â€” only behind your own proxy |
| `WEBAUTHN_RP_ID`, `WEBAUTHN_ORIGIN` | `localhost`, `http://localhost:5000` | Passkey identity; change for a real domain |
| `SMTP_*`, `MAIL_FROM_NAME` | unset / `587` / `starttls` | Gmail delivery. Without `SMTP_HOST`, codes print to the terminal as `[DEV MAIL]` |
| `GOOGLE_CLIENT_ID`, `GOOGLE_CLIENT_SECRET`, `GOOGLE_REDIRECT_URI` | unset | Enables â€œContinue with Googleâ€; button is always shown |
| `APP_ENV` | `development` | `production` refuses to start with an unsafe config (see `docs/M1_security_notes.md` Â§6) |
| `PASSWORD_BREACH_CHECK` | `1` | `0` skips the Have I Been Pwned check (it fails open when offline anyway) |
| `TRAVEL_ACTION` | `alert` | `revoke` also ends a session that jumps to a distant network |

<details>
<summary><strong>Gmail setup (App Password)</strong></summary>

Use a dedicated Gmail account, not a personal one.

1. Turn on 2-Step Verification: <https://myaccount.google.com/security>.
2. Create an App Password: <https://myaccount.google.com/apppasswords> â†’ name it `SecureShop`. Google shows it **once**.
3. Put it in root `.env`:

   ```ini
   SMTP_HOST=smtp.gmail.com
   SMTP_PORT=587
   SMTP_SECURITY=starttls
   SMTP_USER=yourshop@gmail.com
   SMTP_PASSWORD=abcd efgh ijkl mnop
   ```

   Spaces in the password are ignored.
4. Test: `flask --app app send-test-mail you@example.com` (prints `OK` or the reason).

| Problem | Fix |
|---|---|
| `rejected the login (code 535)` | Wrong/revoked App Password, or you used the normal password |
| App Passwords page missing | 2-Step Verification is off, or the account is protected/admin-blocked |
| Timeout / `OSError` | Port 587 blocked: try `SMTP_PORT=465`, `SMTP_SECURITY=ssl` |
| Mail in spam | Mark *Not spam* once |
| Sender shows Gmail address | Normal for Gmail |

A normal Gmail account sends ~500 messages/day. The password is never logged. If it leaks, revoke it on the same Google page.

</details>

<details>
<summary><strong>Google sign-in setup</strong></summary>

1. Create a project at <https://console.cloud.google.com/> named `SecureShop`.
2. Configure the OAuth consent screen: External, app name `SecureShop`, support email, default scopes. Leave it in **Testing** and add every teammate's Gmail as a Test user.
3. Create an OAuth client (Web application) and register the callback URI(s) you intend to use:

   ```text
   http://localhost:5000/auth/google/callback
   https://localhost:5000/auth/google/callback
   ```

   Registering both is okay, but the app uses only the one set in `GOOGLE_REDIRECT_URI`; it must match the running protocol exactly.
4. Copy the Client ID and secret into `.env` as `GOOGLE_CLIENT_ID` and `GOOGLE_CLIENT_SECRET`. For HTTP, keep the default `http://localhost:5000/auth/google/callback` and run `python app.py`.
5. To test HTTPS locally, set `GOOGLE_REDIRECT_URI=https://localhost:5000/auth/google/callback`, `SESSION_COOKIE_SECURE=1`, and `WEBAUTHN_ORIGIN=https://localhost:5000`, then run `python app.py --https`. The local HTTPS certificate is self-signed, so the browser will show a certificate warning.

`redirect_uri_mismatch` means the registered URI differs from `GOOGLE_REDIRECT_URI`. `access_denied` usually means the Gmail is not on the Test users list.

</details>

---

## 3. Test accounts and login flow

| Role | Email | Password | Store credit |
|---|---|---|---|
| Admin | `admin@secureshop.local` | `Admin#12345` | $1000.00 |
| User | `user@secureshop.local` | `User#12345` | $100.00 |

New registrations get $100.00 credit. Demo coupon: `WELCOME10` (10% off). The newsletter issues a single-use 10% coupon.

**Registration and login both end in a second factor.**

- **Register:** the form goes straight to *Set up two-step verification*. Choose **Email code** or **Passkey**; an emailed code is sent first. That code is also the email confirmation â€” there is no separate link step.
- **Later logins:** password, then emailed code or passkey.
- **Seeded accounts:** asked to set up two-step verification on first login.
- **No SMTP configured:** the code is printed in the server terminal as `[DEV MAIL]`.
- Method can be changed later on the Account page (requires the password).
- **Lost your passkey or email access?** On the second-step page open *Use a recovery code*. Create codes beforehand on the Account page.
- **Forgot your password?** Link on the login page: emailed code + one recovery code, then a new password. You still need your second factor to log in afterwards.

**Rules testers will hit:**

- New passwords must be 12â€“128 characters and not common/breached (e.g. `password1234` is refused; `violet tractor sandwich` is fine).
- 5 wrong passwords for one email lock it for 15 minutes. To unlock early in development: `flask --app app init-db`, or wait.
- Registering an email that already has an account looks like a normal sign-up but never completes (anti-enumeration); the owner gets a notice email in the terminal.
- Scripts that POST forms (curl, Burp, Python `requests`) must first GET the page and send its `csrf_token`.

---

## 4. Project layout and architecture

**Root files** are the entry point and shared plumbing. **Feature folders** are named after what they do. `templates/` and `static/` stay at the root for Flask. `naive/` is a separate vulnerable app and is never imported by `app.py`.

```text
secureshop/
â”œâ”€â”€ app.py                 app factory, security headers, error pages
â”œâ”€â”€ config.py              settings + .env loader
â”œâ”€â”€ db.py / schema.sql     SQLite helper, seed data, tables
â”œâ”€â”€ requirements*.txt      runtime and test dependencies
â”œâ”€â”€ .env.example           copy to root .env (git-ignored)
â”œâ”€â”€ README.md / TIMELINE.md
â”œâ”€â”€ identity/              auth, account, sessions, mfa, passkeys, google_login,
â”‚                          csrf, throttle, passwords, recovery, reset
â”œâ”€â”€ catalog/               product list, search, filter, detail
â”œâ”€â”€ cart/                  session cart + coupon
â”œâ”€â”€ commerce/              orders + newsletter marketing
â”œâ”€â”€ administration/        admin panel
â”œâ”€â”€ services/              mailer
â”œâ”€â”€ templates/  static/  tests/  instance/
â””â”€â”€ naive/                 deliberately vulnerable twin (README inside)
```

```text
Browser â”€â”€â–º app.py (factory, CSP, headers, error pages)
               â”‚
               â”œâ”€ identity/auth.py        register / password step / logout / decorators
               â”œâ”€ identity/mfa.py         email codes, enrolment, pending login, method switch
               â”œâ”€ identity/passkeys.py    WebAuthn JSON API + static/js/passkey.js
               â”œâ”€ identity/google_login.py Google OIDC (state, nonce, PKCE, safe linking)
               â”œâ”€ identity/sessions.py    hashed token, rotation, timeouts, revocation, audit
               â”œâ”€ identity/account.py     profile, password change, active sessions, recovery codes
               â”œâ”€ identity/csrf.py        CSRF token on every POST + Origin check
               â”œâ”€ identity/throttle.py    password-login and registration rate limits
               â”œâ”€ identity/passwords.py   password policy + Have I Been Pwned check
               â”œâ”€ identity/recovery.py    one-time recovery codes (backup factor)
               â”œâ”€ identity/reset.py       forgot password: email code + recovery code
               â”œâ”€ services/mailer.py      SMTP STARTTLS/SSL, dev-console fallback
               â”œâ”€ catalog/catalog.py      browse / search / filter
               â”œâ”€ cart/cart.py            cart + coupon (prices from DB)
               â”œâ”€ commerce/marketing.py   newsletter â†’ single-use coupon
               â”œâ”€ commerce/orders.py      checkout, confirmation, history
               â””â”€ administration/admin.py users, products, coupons
             db.py â”€â”€â–º SQLite (users, products, coupons, orders, sessions,
                              security_events, email_codes, passkeys, ...)
```

**Registration:** `register` â†’ unconfirmed account â†’ setup code emailed â†’ email code confirms address â†’ [passkey registered] â†’ `finish_login()`.

**Login:** password OK â†’ `session["pending"]` (not logged in, only `/mfa/*` for 10 min) â†’ email code or passkey â†’ `identity/auth.py::finish_login()` creates the one server-side session. Google sign-in does its own MFA and goes straight to `finish_login()`.

**Checkout:** the cart stores only `{product_id: qty}`. Inside one `BEGIN IMMEDIATE`, the server re-reads prices, stock, coupon and credit, so the browser cannot set a price.

---

## 5. Features â€” done

| Brief Â§2 feature | Where | Status |
|---|---|---|
| Registration, confirmation, login, logout, password reset | `identity/auth.py`, `identity/mfa.py`, `identity/passkeys.py`, `identity/google_login.py`, `identity/reset.py` | Working |
| Product catalogue with search/filter | `catalog/catalog.py` | Working |
| Cart: add, remove, change quantity, session-persistent | `cart/cart.py` | Working |
| Coupons at checkout; newsletter issues a coupon | `cart/cart.py`, `commerce/marketing.py` | Working |
| Checkout with store credit, confirmation, order history | `commerce/orders.py` | Working |
| Account page: profile, own orders, recovery codes, sessions with last IP | `identity/account.py` | Working |
| Admin panel: users, products, coupons | `administration/admin.py` | Working |
| Usability: navigation, errors, desktop/mobile | `templates/`, `static/style.css` | Working |
| Bonus: email MFA, passkeys, Google login, session list, recovery codes, impossible-travel alerts | section 6 | Working |

---

## 6. Security coverage â€” done

These rows seed the **Security Coverage Matrix** (section 8). â€œPartialâ€ means the defence exists but the topic is not complete; the gap is in section 7.

| # | Attack / weakness | Defence | Code | Evidence |
|---|---|---|---|---|
| 1 | SQL injection | Bound `?` parameters everywhere; dynamic fragment only appends constants; LIKE wildcards escaped; `<int:>` path IDs | `db.py`, all feature modules, `catalog/catalog.py` | `test_injection_xss.py`: AST scan + 20+ live payloads |
| 2 | Reflected/stored XSS | Jinja autoescape, no `\|safe`/inline handlers, CSP `script-src 'self'`, `frame-ancestors 'none'`, `form-action 'self'` | `app.py`, `templates/` | `test_injection_xss.py` DOM parser; Chromium blocked an injected script |
| 3 | Session hijacking / cookie theft | 256-bit opaque token, DB stores SHA-256, UA binding, HttpOnly + SameSite=Strict + `Secure`/`__Host-` on HTTPS | `identity/sessions.py` | `test_sessions.py`: stolen cookie rejected and revoked |
| 4 | Replay / stale tokens / fixation | 15-min rotation with 30 s grace, 30-min idle + 8-h absolute timeouts, server-side revocation | `identity/sessions.py`, `identity/auth.py` | `test_sessions.py` |
| 5 | Credential stuffing / stolen password | Password alone never logs in; MFA required for every local account | `identity/auth.py`, `identity/mfa.py` | `test_mfa.py` |
| 6 | Email-code brute force | 6-digit CSPRNG, HMAC-stored, single-use, 10-min expiry, 5 tries, 30 s cooldown, 10-failure lockout | `identity/mfa.py` | `test_mfa.py` |
| 7 | MFA enrolment takeover | Cannot enrol over an existing method; first enrolment requires the emailed code | `identity/mfa.py` | `test_mfa.py` Â§10â€“11 |
| 8 | Phishing / AiTM | Passkeys bound to origin; user verification required | `identity/passkeys.py` | `test_passkeys.py`: wrong origin/RP/key/user, replay, clone |
| 9 | OAuth attacks | `state`, `nonce`, PKCE S256, fixed redirect, signature/audience/expiry, `email_verified` | `identity/google_login.py` | `test_google.py` |
| 10 | Account pre-hijacking via Google | Unconfirmed squatters' password, passkeys and sessions are discarded | `identity/google_login.py` | `test_google.py` Â§6 |
| 11 | Broken access control *(partial)* | `login_required`, `admin_required`, 404 for another user's order, admin cannot change own role | `identity/auth.py`, `commerce/orders.py`, `administration/admin.py` | `smoke_test.py` |
| 12 | Price / quantity tampering | Prices from DB, qty 1â€“99, stock/credit rechecked in transaction | `cart/cart.py`, `commerce/orders.py` | `smoke_test.py` |
| 13 | Weak credential storage | Salted Werkzeug hash: scrypt when available, PBKDF2-SHA256 fallback when Python lacks scrypt | `identity/password_hash.py` | `smoke_test.py` |
| 14 | Hard-coded secrets *(partial)* | Secrets from env / git-ignored `.env`, never logged | `config.py`, `services/mailer.py` | `test_mailer.py`; scan still to do (section 7) |
| 15 | Error information leakage | Debug off, generic 400/403/404/413/500, identical 404 for â€œmissingâ€/â€œnot yoursâ€ | `app.py` | `smoke_test.py` |
| 16 | No audit trail *(partial)* | `security_events` for logins, failures, logouts, MFA/password changes, hijacks, OAuth | `identity/sessions.py` | `test_sessions.py`, `test_mfa.py` |
| 17 | Mail credential theft / downgrade | TLS before AUTH, certificate + hostname verified, no password over plaintext to remote host | `services/mailer.py` | `test_mailer.py` against real TLS SMTP |
| 18 | Email address squatting | Unproven address can be re-registered; squatter's credentials/codes wiped | `identity/auth.py` | `test_mfa.py` Â§13 |
| 19 | Mail outage | Friendly failure, no unusable code left, immediate retry, failure audited | `identity/mfa.py`, `services/mailer.py` | `test_mfa.py`, `test_mailer.py` |
| 20 | CSRF | Per-session token on every POST form and the passkey API, Origin check, rotation at login/logout | `identity/csrf.py`, templates, `static/js/passkey.js` | `test_m1_hardening.py` Â§1 |
| 21 | Password brute force / stuffing / spraying | 5 fails per email and 20 per IP in 15 min, checked before the password; registration capped per IP | `identity/throttle.py` | `test_m1_hardening.py` Â§2 |
| 22 | Weak / breached passwords | 12â€“128 chars, no composition rules, common list, personal info, HIBP k-anonymity | `identity/passwords.py` | `test_m1_hardening.py` Â§3 |
| 23 | Account enumeration | Decoy flow for taken emails, dummy hash for unknown logins, identical reset responses | `identity/auth.py`, `identity/mfa.py`, `identity/reset.py` | `test_m1_hardening.py` Â§4, Â§6 |
| 24 | Lost second factor / help-desk social engineering | Single-use salted recovery-code hashes, shown once; reset needs email code + recovery code | `identity/recovery.py`, `identity/reset.py` | `test_m1_hardening.py` Â§5â€“6 |
| 25 | Session used from far away (impossible travel) | IP changes logged; distant jump within 10 min flagged and the user emailed; optional revoke | `identity/sessions.py` | `test_m1_hardening.py` Â§7 |
| 26 | Insecure deployment | `APP_ENV=production` startup check; HTTPS profile with `__Host-` cookie and HSTS | `config.py`, `app.py` | `test_m1_hardening.py` Â§8 |
| 27 | Integer overflow on IDs | Bounded `<int:>` converter (1..2â¶Â³âˆ’1) on every route; huge IDs are 404 instead of a 500 crash | `converters.py`, `app.py` | `test_m2_input_validation.py` |
| 28 | Quantity / input bounds | ASCII-digit whitelist, qty 1â€“99, search 100 / category 50 / coupon 40 chars, email â‰¤254 never truncated, withdrawn products dropped | `cart/cart.py`, `catalog/catalog.py`, `identity/auth.py` | `test_m2_input_validation.py` |
| 29 | Command injection / path traversal / SSRF / deserialization | N/A by construction, proven by AST scans: no shell or eval calls, no request-derived file paths, fixed https hosts only, no pickle/yaml; signed-JSON session | whole secure app | `test_m2_input_validation.py`; `docs/M2_security_notes.md` |

---

## 7. Work left â€” team checklist

**How to use this section.** For every item you finish:

1. Add a row to the **Security Coverage Matrix** (attack scenario, root cause, defence, code location, evidence).
2. Show the attack working in `naive/` on port 5001 and failing in the real app on port 5000.
3. Save the request/response or screenshot as evidence, then tick the box.

Status words: **Done** âœ… Â· **Partial** ðŸŸ¡ Â· **Planned** âŒ Â· **N/A (document why)** â¬œ.

### 7.1 Everyone â€” do these first

- [x] **Create the Git repository.** The repository and `feat/m1-hardening` branch exist. Continue with small commits, PR reviews, and meaningful contributions from every member.
- [ ] **Fix the team structure.** The brief requires **6 members (3 Red + 3 Blue)**; `TIMELINE.md` currently defines only M1â€“M4. Assign the six roles and update ownership.
- [ ] **Write the Security Coverage Matrix** â€” one row per topic taught, using sections 6 and 7 as the starting data.
- [ ] **Complete the naive-vs-defended demos** â€” `naive/` already has the stripped-down app; capture each attack there and the same request failing on the real app.
- [ ] **Self-test with the lab tools** for every matrix row; fix what breaks and keep evidence.
- [ ] **Run the Red Team vs Blue Team window** â€” findings need request, result and severity; Blue fixes and documents.
- [ ] **Write the reports**: Security Design Report (8â€“12 pages), Attack Evidence Report, Red Team Penetration Test Report.
- [ ] **Rehearse the 10â€“15 min demo**; every member must explain their own files in Q&A.

### 7.2 M1 â€” identity, sessions, crypto and HTTPS

Design, trade-offs, randomness/key inventory and the crypto review: **`docs/M1_security_notes.md`**.

- [x] CSRF tokens on every state-changing form and the passkey API, plus an Origin check (`identity/csrf.py`).
- [x] Rate limiting and temporary lockout on the **password** login, per email and per IP; registration capped per IP (`identity/throttle.py`).
- [x] Password policy: 12â€“128 characters, common, personal-info and Have I Been Pwned checks (`identity/passwords.py`).
- [x] Account enumeration removed: decoy flow on register, dummy hash on login, identical reset responses.
- [x] Recovery codes for a lost passkey; forgot-password needs an emailed code **and** a recovery code (`identity/recovery.py`, `identity/reset.py`).
- [x] HTTPS deployment profile: `APP_ENV=production` startup check, `python app.py --https` for local testing, HSTS and `__Host-` cookie tests.
- [x] Impossible travel: IP changes logged per session; distant jumps flagged and the user emailed (`TRAVEL_ACTION=revoke` to end the session).
- [x] Randomness sources and key handling documented; every crypto call reviewed (email-code HMAC now uses a derived sub-key).
- [x] Confirmation-link expiry: N/A, there is no link; the 10-minute email-code expiry is documented instead.
- [x] M1 evidence index, 109-check transcript, and live naive-vs-defended screenshots for the browser-demonstrable items: [`evidence/m1/`](evidence/m1/README.md).

### 7.3 M2 â€” catalogue, cart, injection and input validation

Design, N/A justifications and findings: **`docs/M2_security_notes.md`**. Tests: `tests/test_m2_input_validation.py`.

- [x] **Command injection / path traversal** documented as N/A, with AST code-scan tests and live traversal requests.
- [x] **SSRF** documented as N/A (only Google and HIBP fixed https hosts); scan proves no outbound URL comes from the request.
- [x] Bounds/regression tests: quantity 1â€“99, email length 254, huge numbers, LIKE wildcards `%`/`_`.
- [x] Email-truncation test from the labs: 255-character address rejected, not silently truncated.
- [x] Buffer overflow / off-by-one documented as N/A, with edge tests as evidence.
- [x] Insecure-deserialization scan (no `pickle`/`yaml`); forged and tampered session cookies ignored.
- [x] Log4Shell N/A note.
- [x] **Found and fixed:** IDs above 2â¶Â³âˆ’1 crashed every `<int:>` route with a 500 (`converters.py`); `cart.update` accepted withdrawn products; `int()` accepted Unicode digits as quantities.
- [x] Naive-vs-defended demos with saved evidence: transcripts + screenshots in `evidence/m2/` (command injection, path traversal, SSRF, quantity/price tampering, integer overflow before/after the fix).

### 7.4 M3 â€” commerce, admin, logging and business logic

- [ ] IDOR sweep: horizontal/vertical escalation tests on **every** ID-taking route (cart, orders, admin).
- [ ] Coupon abuse: per-user use limits, stacking and alternating-code replay tests (naive app demonstrates the attack).
- [ ] Race-condition test on checkout: stock, credit and coupon under concurrent requests (`BEGIN IMMEDIATE` exists but is untested).
- [ ] Workflow-bypass / step-skipping tests: pending MFA state, checkout steps, admin actions.
- [ ] Admin **security log** page plus alert thresholds (failure bursts, session-hijack events).
- [ ] Admin-action logging for repudiation (who changed what) â€” currently only auth events are audited.
- [ ] Help-desk social-engineering policy: no password/MFA reset without a verified-identity step.
- [ ] Fault-injection tests: DB error during checkout, mail failure during login, confirm no partial state.
- [ ] **Bonus:** behavioural / RAT / bot checks (request-rate and timing anomalies on login and checkout).

### 7.5 M4 â€” supply chain, configuration, matrix and reports

- [ ] Pin dependency versions **with hashes**, add `pip-audit`, publish an SBOM list, and remove unused packages (e.g. `flask-cors` is installed locally but not declared or used).
- [ ] CI check for pinned dependencies and a **secret-scan** test (no hardcoded credentials in source).
- [ ] Security misconfiguration review: remove/regenerate demo credentials for â€œproductionâ€, CORS stance, static/directory exposure check, debug off.
- [ ] Software/data integrity notes for updates; review of every `session` write.
- [ ] Lead the **Security Design Report** (threat model + full matrix); collect the Attack Evidence and Red Team reports.
- [ ] Write the demo script and keep the README/TIMELINE updated after every PR.

---

## 8. Course deliverables and deadlines

| Deliverable | Owner | Status |
|---|---|---|
| Source in Git, meaningful commits from every member | all | ðŸŸ¡ repo on GitHub; M1 branch pushed; other members' commits pending |
| README: setup, test accounts, one-page architecture | M4 | âœ… this file |
| Security Coverage Matrix | all | Partial: see `docs/security_coverage_matrix.md`; open M3/M4 gaps remain |
| Naive-vs-defended demo for every topic | each topic owner | Partial: M1 test evidence and M2 HTTP evidence saved; M3/M4 demos pending |
| Self-test with lab tools + kept evidence | all | âŒ |
| Red Team vs Blue Team exercise + findings report | 3 Red / 3 Blue | âŒ |
| Security Design Report (8â€“12 pages) | M4 lead, all contribute | âŒ |
| Attack Evidence Report | all | âŒ |
| Red Team Penetration Test Report | Red members | âŒ |
| Live demo (10â€“15 min) + individual Q&A | all | âŒ |

**Deadlines from the brief:** Week 9 Phase 1 (requirements, design, threat model, first defended version) â†’ Week 10 Phase 1 discussion (5 marks) â†’ Week 14 Phase 2 (15 marks: complete site, matrix, reports, Red Team, demo).

---

## 9. Design decisions and trade-offs

- **Network binding is off by default.** It logs people out when they move between Wi-Fi and mobile data; User-Agent binding stays on. Enable with `SESSION_BIND_IP=1` for higher assurance. Instead, every IP change is logged and a distant jump within 10 minutes is flagged and emailed (`TRAVEL_ACTION=revoke` to also sign out). This is a network-prefix heuristic, not GeoIP.
- **A fingerprint mismatch revokes the session for everyone** (fail closed): the real user logs in again, the thief gets nothing.
- **Google sign-in skips our second factor.** Google applies its own MFA and there is no local password to phish. A linked account can therefore be entered both ways â€” be ready to defend this in Q&A.
- **Auto-linking by email** happens only to a *confirmed* local account and only when Google reports `email_verified: true`; unconfirmed squatters are handled safely.
- **Email codes are weaker than passkeys** (email can be phished/intercepted). They are offered because the brief asks for email MFA; passkeys are recommended.
- **Binding and CSP are defence in depth.** User-Agent/IP are not secrets; HTTPS, HttpOnly and XSS defences cover the rest.
- **Email confirmation is merged into two-step setup** â€” one code proves the address and confirms the account.
- **Dev-mode email prints to the console** â€” set `SMTP_HOST` for real delivery.
- **Passkeys need `localhost`**, not `127.0.0.1`, and a modern browser.
- **Lockout can be abused to delay a victim** for 15 minutes. We accept this: it is temporary, Google sign-in still works, and the per-IP limit stops one machine locking many accounts.
- **The breach-password check fails open.** If Have I Been Pwned is unreachable, sign-up continues (logged); length, common-list and personal-info rules still apply.
- **Password reset needs two proofs** (email code + recovery code). Email alone would let a mailbox thief take the account; users without recovery codes must go through support.
- **Taken emails get a decoy sign-up** rather than an error, so the register form cannot be used to find accounts.
- **Most test suites run with CSRF off** (they use a bare test client, as with Flask-WTF). `tests/test_m1_hardening.py` turns it on and attacks it, and `APP_ENV=production` refuses to run without it.

---

## 10. Tests

```bash
pip install -r requirements-dev.txt      # once
python tests/smoke_test.py               # 44  features end to end
python tests/test_sessions.py            # 39  cookie theft, rotation, timeouts, revocation, legacy-schema migration
python tests/test_m1_hardening.py        # 109 CSRF, lockout, password policy, enumeration, recovery, reset, travel, HTTPS, logic-bug regressions
python tests/test_mfa.py                 # 58  pending login, codes, squatting, lockout, mail failure
python tests/test_passkeys.py            # 35  WebAuthn: phishing, replay, clone, wrong user
python tests/test_google.py              # 37  state/nonce/PKCE, linking, pre-hijack
python tests/test_injection_xss.py       # 45  SQLi/XSS static scan + live payloads + CSP
python tests/test_mailer.py              # 30  .env, real TLS SMTP, failures
python tests/test_m2_input_validation.py # 51  cmd injection, traversal, SSRF, deserialization scans; bounds
```

**448 checks total.** No server needed; suites use the Flask test client and a temporary DB. The SQLi/XSS static scan covers root and feature-package `.py` files but deliberately skips `tests/` and `naive/`, so the vulnerable demo cannot weaken the real checks. M1 evidence transcript: `evidence/m1/m1_test_run.txt` (109 passed, 0 failed).

One manual check is still required: `flask --app app send-test-mail you@example.com` with your real App Password. The passkey flow was also exercised in Chromium with a virtual authenticator, and CSP blocked an injected inline script.

---

## 11. Team workflow

Ownership and the push order are in **`TIMELINE.md`**. Rules:

- Small commits that only touch **your own** files.
- Work on a branch (`feat/<name>`), open a PR, someone else reviews before merge.
- Always `git pull` before pushing.
- Every member must be able to explain every line they submit.
- Each Phase 3 item is its own commit **plus** a Coverage Matrix row **plus** a naive-vs-defended demo.

---

## Updates

### Belal

- **Application and baseline defenses:** protections for SQL injection, XSS, and server-side session tokens; added Google sign-in, email MFA, and passkeys.

- **Google OAuth callback troubleshooting:** confirmed that Google may have both HTTP and HTTPS callback URLs registered, but each app run sends only its configured `GOOGLE_REDIRECT_URI`; the scheme, host, port, and path must match. Documented HTTP and local HTTPS startup settings. The app binds explicitly to `127.0.0.1` while users access it as `localhost`.
- **Verification and test isolation:** checked that both local protocol profiles serve the callback and that Google sign-in starts with the configured redirect URI. Updated `tests/test_google.py` to specify its expected callback instead of inheriting a developer's `.env`; all 37 Google OAuth checks pass.

### John

- **Authentication hardening:** added CSRF and Origin checks, login/registration throttling, password-strength and breach checks, account-enumeration protections, recovery codes, and verified password reset.
- **Sessions and deployment:** added production configuration checks, HTTPS cookie/HSTS settings, session IP-change auditing, and impossible-travel alerts with optional revocation.
- **Database and compatibility fixes:** extended the schema for recovery codes and session metadata. Fixed errors caused by older local databases by applying startup migrations for `revoked_reason`, `ip`, `travel_alerted`, `recovery_codes` and the `reset` email-code purpose, preserving existing rows.
- **Testing and documentation:** added and updated the security/MFA/session test suites and security notes. The README documents the stale-database errors, the safe migration behavior, and that `init-db` drops and recreates tables. The current test total is 383.

### Mohamed Hesham

### Mohamed Ashraf

- **Application and baseline defenses:**
Built out the SecureShop Flask/SQLite store, its deliberately vulnerable `naive/` demo.

- **Analysis summary:** the latest commit contained 22 changed files across three areas: a storefront redesign, Python-compatible password hashing, and repository design guidance. The most important finding was that password recovery and account code assumed scrypt was always available; the implementation now selects scrypt when supported and PBKDF2-SHA256 when it is not.
- **Storefront refresh:** replaced the basic catalogue view with a more structured shop hero, search and category filters, accessible product cards, category artwork, improved empty states, and an expanded product-detail layout. Updated the shared header/footer and added responsive CSS for mobile, tablet, and desktop.
- **Password compatibility:** added `identity/password_hash.py` as the shared hashing wrapper. The app now uses scrypt when `hashlib.scrypt` is available and falls back to salted PBKDF2-SHA256 with 600,000 iterations. All password, MFA, recovery, reset, account, Google-login, and database seed paths use the wrapper.
- **Server improvements:** added `--port` support to `app.py`, allowing the development server port to be overridden while keeping port 5000 as the default.
- **Tests and security documentation:** updated `test_m1_hardening.py` to verify recovery-code hashes for both supported algorithms and clarified the scrypt/PBKDF2 fallback in `README.md` and `docs/M1_security_notes.md`.
- **UI development guidance:** added `AGENTS.md`, the DMCTN Cursor Taste Gate, and brand, redesign, and taste skill documents. These files require design-read, responsive, accessibility, and anti-generic-AI checks before frontend implementation.
- **Documentation cleanup:** converted the non-English instructional prose in the Cursor rule, prompt example, and UI skill documents to English while preserving technical names, routes, and commands.

### Omar Ahmed

### Omar Gaafar

- **M2 input validation:** added `tests/test_m2_input_validation.py` (51 checks): AST scans proving no command injection, path traversal, SSRF or insecure deserialization paths, plus live bounds tests for IDs, quantities, search text, email length and coupon codes.
- **Fixes:** bounded `<int:>` URL converter so oversized IDs return 404 instead of crashing with `OverflowError` (`converters.py`); strict ASCII quantity parsing and withdrawn-product handling in `cart/cart.py`.
- **Docs:** `docs/M2_security_notes.md` with matrix rows, N/A justifications, findings and demo steps.
- **Evidence:** `evidence/m2/` holds naive-vs-defended request/response transcripts and screenshots for every M2 demo, reproducible with `evidence/m2/capture.py`.
