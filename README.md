# SecureShop

**CET431 Software Security — Fall 2026.** A small Flask + SQLite e-commerce site where both the features and the defences are graded.

|                         |                                                                                                                      |
| ----------------------- | -------------------------------------------------------------------------------------------------------------------- |
| Secure app              | `python app.py` → [http://localhost:5000](http://localhost:5000)                                                   |
| Naive (vulnerable) demo | `python naive/app.py` → [http://127.0.0.1:5001](http://127.0.0.1:5001)                                             |
| Tests                   | Isolated Flask test suites; see section 10                                                                           |
| Branch                  | `main` — M4 has committed and synced with `origin/main`                                             |
| Current state           | M3 defenses and local evidence are present; M4 supply-chain controls and report drafts are committed; hosted CI and the team exercise remain pending |

> **Read this first:** section **7. Work left — team checklist** is the action list for the team. Every completed item needs a Coverage Matrix row, a naive-vs-defended demo and evidence before it can be ticked.

### M1 fixes integrated with M3

The M1 authentication fixes preserve M3's database-backed MFA challenges and checkout protections. They reset per-email login failures after a correct password without resetting the per-IP spray count, reject overlong login inputs instead of truncating them, invalidate pending login challenges after credential changes, mask the address entered in registration decoys, and explain CSRF rejections. No schema change was needed. See [`docs/M1_security_notes.md`](docs/M1_security_notes.md).

---

## Contents

1. [At a glance](#1-at-a-glance)
2. [Quick start](#2-quick-start)
3. [Test accounts and login flow](#3-test-accounts-and-login-flow)
4. [Project layout and architecture](#4-project-layout-and-architecture)
5. [Features — done](#5-features--done)
6. [Security coverage — done](#6-security-coverage--done)
7. [Work left — team checklist](#7-work-left--team-checklist)
8. [Course deliverables and deadlines](#8-course-deliverables-and-deadlines)
9. [Design decisions and trade-offs](#9-design-decisions-and-trade-offs)
10. [Tests](#10-tests)
11. [Team workflow](#11-team-workflow)
12. [Credits](#12-credits)

---

## 1. At a glance

| Area                          | Status            | Notes                                                                                                                |
| ----------------------------- | ----------------- | -------------------------------------------------------------------------------------------------------------------- |
| Required features             | ✅ Done           | All 8 items from brief §2 work end to end                                                                           |
| Core security                 | ✅ / 🟡           | SQLi, XSS, CSRF, sessions, MFA, OAuth, pricing, lockout, password policy and enumeration are defended; see section 6 |
| Automated tests               | ✅                | Isolated suites cover core defenses and M3 cases; `schema.sql` is the canonical database definition                |
| Naive vulnerable twin         | ✅ Done           | `naive/` app on port 5001, excluded from secure scans                                                              |
| Git repository                | ✅ Available   | `main` is synced with `origin/main` at M4 commit `c0ff9a5`; team review and course deliverables remain               |
| Security Coverage Matrix      | 🟡 In progress | M3 tests and local transcripts are documented; the consolidated M4 matrix is drafted, with course evidence remaining |
| Reports and Red/Blue exercise | 🟡 Partial        | Local loopback window recorded; named 6-person fixed-window sign-off and retests remain             |
| Team split                    | ✅ Assigned       | 3 Red Team members and 3 Blue Team members assigned in `TIMELINE.md`                                               |

---

## 2. Quick start

```bash
python -m venv venv
# Windows: venv\Scripts\activate   |   macOS/Linux: source venv/bin/activate
python -m pip install --require-hashes -r requirements.txt
python app.py                       # creates instance/secureshop.db on first run
```

Open **[http://localhost:5000](http://localhost:5000)**, not `127.0.0.1` — WebAuthn/passkeys refuse an IP address as the site identity.

`schema.sql` is the complete schema for a new or reset database. In development, the first run executes it and seeds demo data. With `APP_ENV=production`, a fresh database gets the schema without seeded demo accounts; production identities must be provisioned separately. On later starts, the app safely checks for known older authentication/session/M3 schema and adds missing tables or columns without dropping existing data.

To deliberately reset and reseed a disposable database:

```bash
flask --app app init-db
```

You can also run `python app.py --rb` to reset and reseed before the server starts.

Try the HTTPS profile locally (self-signed certificate):

```bash
python app.py --https                # https://localhost:5000
```

### Existing database schema mismatches

Startup upgrades cover known older versions: session metadata, MFA/WebAuthn challenges, email-code reset support, recovery codes, admin audit, and coupon-redemption tracking. Existing rows are preserved; the email-code constraint update copies its rows in a transaction, and historical coupon uses are backfilled once. The upgrader does not guess how to repair a database missing core store tables.

Use `python app.py --rb` or `flask --app app init-db` only when you intend to delete all existing data and rebuild from `schema.sql`. MFA and one-use WebAuthn workflow state remains stored in `auth_challenges`; the browser holds only an opaque token whose hash is stored in the database.

Run the vulnerable demo separately (own database, own port):

```bash
python naive/app.py                 # http://127.0.0.1:5001
```

### 2.1 Settings

Copy `.env.example` to **`.env` in the project root**. `config.py` loads it automatically; real environment variables win. `.env` is git-ignored and must never be committed. Everything is optional for local development.

| Variable                                                                | Default                                  | Purpose                                                                                              |
| ----------------------------------------------------------------------- | ---------------------------------------- | ---------------------------------------------------------------------------------------------------- |
| `SECRET_KEY`                                                          | random per start                         | Signs the cart/flash cookie and keys the email-code HMAC. **Set a fixed value in production.** |
| `DATABASE`                                                            | `instance/secureshop.db`               | SQLite file path                                                                                     |
| `SESSION_COOKIE_SECURE`                                               | `0`                                    | Set `1` behind HTTPS: `Secure` flag, `__Host-sid` name, HSTS header                            |
| `SESSION_BIND_IP`                                                     | `0`                                    | `1` binds a session to /24 IPv4 or /64 IPv6. Off by default; see section 9                         |
| `BEHIND_PROXY`                                                        | unset                                    | `1` trusts one `X-Forwarded-For` hop — only behind your own proxy                               |
| `WEBAUTHN_RP_ID`, `WEBAUTHN_ORIGIN`                                 | `localhost`, `http://localhost:5000` | Passkey identity; change for a real domain                                                           |
| `SMTP_*`, `MAIL_FROM_NAME`                                          | unset / `587` / `starttls`           | Gmail delivery. Without `SMTP_HOST`, codes print to the terminal as `[DEV MAIL]`                 |
| `GOOGLE_CLIENT_ID`, `GOOGLE_CLIENT_SECRET`, `GOOGLE_REDIRECT_URI` | unset                                    | Enables “Continue with Google”; button is always shown                                             |
| `APP_ENV`                                                             | `development`                          | `production` refuses to start with an unsafe config (see `docs/M1_security_notes.md` §6)        |
| `PASSWORD_BREACH_CHECK`                                               | `1`                                    | `0` skips the Have I Been Pwned check (it fails open when offline anyway)                          |
| `TRAVEL_ACTION`                                                       | `alert`                                | `revoke` also ends a session that jumps to a distant network                                       |

<details>
<summary><strong>Gmail setup (App Password)</strong></summary>

Use a dedicated Gmail account, not a personal one.

1. Turn on 2-Step Verification: [https://myaccount.google.com/security](https://myaccount.google.com/security).
2. Create an App Password: [https://myaccount.google.com/apppasswords](https://myaccount.google.com/apppasswords) → name it `SecureShop`. Google shows it **once**.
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

| Problem                           | Fix                                                                   |
| --------------------------------- | --------------------------------------------------------------------- |
| `rejected the login (code 535)` | Wrong/revoked App Password, or you used the normal password           |
| App Passwords page missing        | 2-Step Verification is off, or the account is protected/admin-blocked |
| Timeout / `OSError`             | Port 587 blocked: try `SMTP_PORT=465`, `SMTP_SECURITY=ssl`        |
| Mail in spam                      | Mark *Not spam* once                                                |
| Sender shows Gmail address        | Normal for Gmail                                                      |

A normal Gmail account sends ~500 messages/day. The password is never logged. If it leaks, revoke it on the same Google page.

</details>

<details>
<summary><strong>Google sign-in setup</strong></summary>

1. Create a project at [https://console.cloud.google.com/](https://console.cloud.google.com/) named `SecureShop`.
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
If the app instead shows `Google sign-in failed`, check the server console or the `detail` for the latest `oauth_token_invalid` row in `security_events`. Diagnostics identify the failing stage and include a safe error category/status when available, but never the authorization code, tokens, or client secret. ID-token verification categories include audience mismatch and token clock/expiry issues. Do not share callback URLs containing `code=` values.

**Resolved local sign-in issue (2026-11-22):** Google returned an ID token, but verification rejected its `iat` as `token_issued_in_future`. The local clock was about two seconds behind Google's HTTP date, and the verifier had zero clock-skew tolerance. The verifier now allows 60 seconds of clock skew; signature, issuer, audience, expiry, state, and nonce validation remain enabled. Stage-specific, sanitized diagnostics are written to the server log and the `security_events` audit detail. Two end-to-end sign-ins succeeded afterward: one with passkey MFA and one with email MFA.

For that local test, HTTPS was served with `python app.py --https`; `GOOGLE_REDIRECT_URI` and `WEBAUTHN_ORIGIN` used `https://localhost:5000`, and `SESSION_COOKIE_SECURE=1`. The Windows Time service was found stopped, but was not started or reconfigured. No Google Cloud Console setting was changed, debug mode was not enabled, and no token/MFA validation was disabled.

</details>

---

## 3. Test accounts and login flow

| Role  | Email                      | Password        | Store credit |
| ----- | -------------------------- | --------------- | ------------ |
| Admin | `admin@secureshop.local` | `Admin#12345` | $1000.00     |
| User  | `user@secureshop.local`  | `User#12345`  | $100.00      |

New registrations get $100.00 credit. Demo coupon: `WELCOME10` (10% off). The newsletter issues a single-use 10% coupon.

**Registration and login both end in a second factor.**

- **Register:** the form goes straight to *Set up two-step verification*. Choose **Email code** or **Passkey**; an emailed code is sent first. That code is also the email confirmation — there is no separate link step.
- **Later logins:** password, then emailed code or passkey.
- **Google sign-in:** Google proves the first factor; a local email code or passkey must also be enrolled on first sign-in and completed on later sign-ins.
- **Seeded accounts:** asked to set up two-step verification on first login.
- **No SMTP configured:** the code is printed in the server terminal as `[DEV MAIL]`.
- Method can be changed later on the Account page (requires the password).

---

## 4. Project layout and architecture

**Root files** are the entry point and shared plumbing. **Feature folders** are named after what they do. `templates/` and `static/` stay at the root for Flask. `naive/` is a separate vulnerable app and is never imported by `app.py`.

```text
secureshop/
├── app.py                 app factory, security headers, error pages
├── config.py              settings + .env loader
├── db.py / schema.sql     SQLite helpers, safe upgrades, seed data, canonical tables
├── requirements*.txt      runtime and test dependencies
├── .env.example           copy to root .env (git-ignored)
├── README.md / TIMELINE.md
├── identity/              auth, account, sessions, challenges, mfa, passkeys, google_login,
│                          csrf, throttle, passwords, recovery, reset
├── catalog/               product list, search, filter, detail
├── cart/                  session cart + coupon
├── commerce/              orders + newsletter marketing
├── administration/        admin panel
├── services/              mailer
├── templates/  static/  tests/  instance/
└── naive/                 deliberately vulnerable twin (README inside)
```

```text
Browser ──► app.py (factory, CSP, headers, error pages)
               │
               ├─ identity/auth.py        register / password step / logout / decorators
               ├─ identity/challenges.py  database-backed MFA and WebAuthn workflow state
               ├─ identity/mfa.py         email codes, enrolment, pending login, method switch
               ├─ identity/passkeys.py    WebAuthn JSON API + static/js/passkey.js
               ├─ identity/google_login.py Google OIDC (state, nonce, PKCE, safe linking)
               ├─ identity/sessions.py    hashed token, rotation, timeouts, revocation, audit
               ├─ identity/account.py     profile, password change, active sessions, recovery codes
               ├─ identity/csrf.py        CSRF token on every POST + Origin check
               ├─ identity/throttle.py    password-login and registration rate limits
               ├─ identity/passwords.py   password policy + Have I Been Pwned check
               ├─ identity/recovery.py    one-time recovery codes (backup factor)
               ├─ identity/reset.py       forgot password: email code + recovery code
               ├─ services/mailer.py      SMTP STARTTLS/SSL, dev-console fallback
               ├─ catalog/catalog.py      browse / search / filter
               ├─ cart/cart.py            cart + coupon (prices from DB)
               ├─ commerce/marketing.py   newsletter → single-use coupon
               ├─ commerce/orders.py      checkout, confirmation, history
               └─ administration/admin.py users, products, coupons
             db.py ──► SQLite (users, products, coupons, orders, sessions,
                              auth_challenges, security_events, email_codes, passkeys, ...)
```

**Registration:** `register` → unconfirmed account → setup code emailed → email code confirms address → [passkey registered] → `finish_login()`.

**Login:** password OK → opaque token for a short-lived, database-backed MFA challenge (not logged in; only `/mfa/*` for 10 min) → email code or passkey → `identity/auth.py::finish_login()` creates the one authenticated server-side session. Google verification is also only the first factor: Google accounts must complete an existing local factor, or enroll one on their first sign-in.

**Checkout:** the cart stores only `{product_id: qty}`. Inside one `BEGIN IMMEDIATE`, the server rebuilds the cart from active products, re-reads prices and coupon eligibility, and conditionally updates stock and credit, so stale prices or browser-supplied values cannot set an order total.

---

## 5. Features — done

| Brief §2 feature                                       | Where                                                                                             | Status  |
| ------------------------------------------------------- | ------------------------------------------------------------------------------------------------- | ------- |
| Registration, confirmation, login, logout               | `identity/auth.py`, `identity/mfa.py`, `identity/passkeys.py`, `identity/google_login.py` | Working |
| Product catalogue with search/filter                    | `catalog/catalog.py`                                                                            | Working |
| Cart: add, remove, change quantity, session-persistent  | `cart/cart.py`                                                                                  | Working |
| Coupons at checkout; newsletter issues a coupon         | `cart/cart.py`, `commerce/marketing.py`                                                       | Working |
| Checkout with store credit, confirmation, order history | `commerce/orders.py`                                                                            | Working |
| Account page: profile and own orders                    | `identity/account.py`                                                                           | Working |
| Admin panel: users, products, coupons                   | `administration/admin.py`                                                                       | Working |
| Usability: navigation, errors, desktop/mobile           | `templates/`, `static/style.css`                                                              | Working |
| Bonus: email MFA, passkeys, Google login, session list  | section 6                                                                                         | Working |

---

## 6. Security coverage — done

These rows seed the **Security Coverage Matrix** (section 8). “Partial” means the defence exists but the topic is not complete; the gap is in section 7.

| #  | Attack / weakness                                           | Defence                                                                                                                                                      | Code                                                                                | Evidence                                                                   |
| -- | ----------------------------------------------------------- | ------------------------------------------------------------------------------------------------------------------------------------------------------------ | ----------------------------------------------------------------------------------- | -------------------------------------------------------------------------- |
| 1  | SQL injection                                               | Bound `?` parameters everywhere; dynamic fragment only appends constants; LIKE wildcards escaped; `<int:>` path IDs                                      | `db.py`, all feature modules, `catalog/catalog.py`                              | `test_injection_xss.py`: AST scan + 20+ live payloads                    |
| 2  | Reflected/stored XSS                                        | Jinja autoescape, no `\|safe`/inline handlers, CSP `script-src 'self'`, `frame-ancestors 'none'`, `form-action 'self'`                                | `app.py`, `templates/`                                                          | `test_injection_xss.py` DOM parser; Chromium blocked an injected script  |
| 3  | Session hijacking / cookie theft                            | 256-bit opaque token, DB stores SHA-256, UA binding, HttpOnly + SameSite=Strict + `Secure`/`__Host-` on HTTPS                                            | `identity/sessions.py`                                                            | `test_sessions.py`: stolen cookie rejected and revoked                   |
| 4  | Replay / stale tokens / fixation                            | 15-min rotation with 30 s grace, 30-min idle + 8-h absolute timeouts, server-side revocation                                                                 | `identity/sessions.py`, `identity/auth.py`                                      | `test_sessions.py`                                                       |
| 5  | Credential stuffing / stolen password                       | Password alone never logs in; MFA required for every local account                                                                                           | `identity/auth.py`, `identity/mfa.py`                                           | `test_mfa.py`                                                            |
| 6  | Email-code brute force                                      | 6-digit CSPRNG, HMAC-stored, single-use, 10-min expiry, 5 tries, 30 s cooldown, 10-failure lockout                                                           | `identity/mfa.py`                                                                 | `test_mfa.py`                                                            |
| 7  | MFA enrolment takeover                                      | Cannot enrol over an existing method; first enrolment requires the emailed code                                                                              | `identity/mfa.py`                                                                 | `test_mfa.py` §10–11                                                   |
| 8  | Phishing / AiTM                                             | Passkeys bound to origin; user verification required                                                                                                         | `identity/passkeys.py`                                                            | `test_passkeys.py`: wrong origin/RP/key/user, replay, clone              |
| 9  | OAuth attacks                                               | `state`, `nonce`, PKCE S256, fixed redirect, signature/audience/expiry, `email_verified`; Google is first factor and local MFA is mandatory            | `identity/google_login.py`, `identity/mfa.py`, `identity/challenges.py`       | `test_google.py`                                                         |
| 10 | Account pre-hijacking via Google                            | Unconfirmed squatters' password, passkeys and sessions are discarded                                                                                         | `identity/google_login.py`                                                        | `test_google.py` §6                                                     |
| 11 | Broken access control                                       | Owner-filtered order lookup returns 404; admin ID routes are role-gated and missing IDs return 404; cart is session-scoped                                   | `identity/auth.py`, `commerce/orders.py`, `administration/admin.py`           | `tests/test_m3_access_workflow.py`                                       |
| 12 | Price / quantity and checkout races                         | Price/coupon eligibility re-read inside `BEGIN IMMEDIATE`; stock, credit and coupon use update conditionally                                               | `cart/cart.py`, `commerce/orders.py`                                            | `tests/test_checkout_transaction.py`, `tests/test_m3_coupons_races.py` |
| 13 | Weak credential storage                                     | Salted Werkzeug hash: scrypt when available, PBKDF2-SHA256 fallback when Python lacks scrypt                                                                 | `identity/password_hash.py`                                                       | `smoke_test.py`                                                          |
| 14 | Hard-coded secrets *(partial)*                            | Secrets from env / git-ignored `.env`, never logged                                                                                                        | `config.py`, `services/mailer.py`                                               | `test_mailer.py`; scan still to do (section 7)                           |
| 15 | Error information leakage                                   | Debug off, generic 400/403/404/413/500, identical 404 for “missing”/“not yours”                                                                          | `app.py`                                                                          | `smoke_test.py`                                                          |
| 16 | Audit trail                                                 | Security log combines auth events and admin changes; privileged mutations record actor, target, before/after values and IP; admin audit rows are append-only | `identity/sessions.py`, `administration/admin.py`, `schema.sql`               | `tests/test_m3_admin_audit.py`                                           |
| 17 | Mail credential theft / downgrade                           | TLS before AUTH, certificate + hostname verified, no password over plaintext to remote host                                                                  | `services/mailer.py`                                                              | `test_mailer.py` against real TLS SMTP                                   |
| 18 | Email address squatting                                     | Unproven address can be re-registered; squatter's credentials/codes wiped                                                                                    | `identity/auth.py`                                                                | `test_mfa.py` §13                                                       |
| 19 | Mail outage                                                 | Friendly failure, no unusable code left, immediate retry, failure audited                                                                                    | `identity/mfa.py`, `services/mailer.py`                                         | `test_mfa.py`, `test_mailer.py`                                        |
| 20 | CSRF                                                        | Per-session token on every POST form and the passkey API, Origin check, rotation at login/logout, explanatory HTML/JSON errors                               | `identity/csrf.py`, templates, `static/js/passkey.js`                           | `test_m1_hardening.py` §1, §9                                          |
| 21 | Password brute force / stuffing / spraying                  | 5 fails per email since the last correct password and 20 per IP in 15 min; successful password does not reset IP spray count; registration capped per IP     | `identity/throttle.py`                                                            | `test_m1_hardening.py` §2, §9                                          |
| 22 | Weak / breached passwords                                   | 12–128 chars, no composition rules, common list, personal info, HIBP k-anonymity                                                                            | `identity/passwords.py`                                                           | `test_m1_hardening.py` §3                                               |
| 23 | Account enumeration                                         | Decoy flow masks the visitor's entered address, dummy hash for unknown logins, identical reset responses                                                     | `identity/auth.py`, `identity/mfa.py`, `identity/reset.py`                    | `test_m1_hardening.py` §4, §9                                          |
| 24 | Lost second factor / help-desk social engineering           | Single-use salted recovery-code hashes, shown once; reset needs email code + recovery code                                                                   | `identity/recovery.py`, `identity/reset.py`                                     | `test_m1_hardening.py` §5–6                                            |
| 25 | Session used from far away (impossible travel)              | IP changes logged; distant jump within 10 min flagged and the user emailed; optional revoke                                                                  | `identity/sessions.py`                                                            | `test_m1_hardening.py` §7                                               |
| 26 | Insecure deployment                                         | `APP_ENV=production` startup check; HTTPS profile with `__Host-` cookie and HSTS                                                                         | `config.py`, `app.py`                                                           | `test_m1_hardening.py` §8                                               |
| 27 | Integer overflow on IDs                                     | Bounded `<int:>` converter (1..2⁶³−1) on every route; huge IDs are 404 instead of a 500 crash                                                           | `converters.py`, `app.py`                                                       | `test_m2_input_validation.py`                                            |
| 28 | Quantity / input bounds                                     | ASCII-digit whitelist, qty 1–99, search 100 / category 50 / coupon 40 chars, email ≤254 never truncated, withdrawn products dropped                        | `cart/cart.py`, `catalog/catalog.py`, `identity/auth.py`                      | `test_m2_input_validation.py`                                            |
| 29 | Command injection / path traversal / SSRF / deserialization | N/A by construction, proven by AST scans: no shell or eval calls, no request-derived file paths, fixed https hosts only, no pickle/yaml; signed-JSON session | whole secure app                                                                    | `test_m2_input_validation.py`; `docs/M2_security_notes.md`             |
| 30 | Coupon replay / guessing / stacking                         | One redemption per account, atomic global use limit, one coupon per order, 128-bit newsletter codes and per-IP invalid-attempt throttle                      | `cart/cart.py`, `commerce/orders.py`, `commerce/marketing.py`, `schema.sql` | `tests/test_m3_coupons_races.py`                                         |
| 31 | Checkout request bursts                                     | Atomic per-account and per-IP windows; excess attempts are blocked, logged and surfaced in the admin security log                                            | `identity/throttle.py`, `commerce/orders.py`, `administration/admin.py`       | `tests/test_m3_checkout_rate_limit.py`                                   |

---

## 7. Work left — team checklist

**How to use this section.** For every item you finish:

1. Add a row to the **Security Coverage Matrix** (attack scenario, root cause, defence, code location, evidence).
2. Show the attack working in `naive/` on port 5001 and failing in the real app on port 5000.
3. Save the request/response or screenshot as evidence, then tick the box.

Status words: **Done** ✅ · **Partial** 🟡 · **Planned** ❌ · **N/A (document why)** ⬜.

### 7.1 Everyone — do these first

- [X] **Create the Git repository.** The repository and `feat/m1-hardening` branch exist. Continue with small commits, PR reviews, and meaningful contributions from every member.
- [X] **Fix the team structure.** The team has **6 members: 3 Red + 3 Blue** assigned below. M1–M4 remain technical work areas, not the team-role split.
- [X] **Write the M3 Security Coverage Matrix** — `docs/M3_security_coverage.md`; M3 coverage is complete, course-wide demos and reports remain separate.
- [X] **Capture M3 naive-vs-defended evidence** — `evidence/m3/` contains isolated local request/result transcripts; the runner uses no external target.
- [X] **Self-test with the lab tools** for every matrix row; fix what breaks and keep evidence. The rerun is recorded in `evidence/self_test/self_test.log` and `evidence/self_test/README.md`.
- [X] **Run a bounded local Red/Blue-style window** — loopback evidence is in `evidence/red_blue/`; the 6-person fixed-window sign-off and formal retest process remain pending.
- [ ] **Write the reports**: Security Design Report (8–12 pages), Attack Evidence Report, Red Team Penetration Test Report.
- [ ] **Rehearse the 10–15 min demo**; every member must explain their own files in Q&A.

### 7.2 M1 — identity, sessions, crypto and HTTPS

Design, trade-offs, randomness/key inventory and the crypto review: **`docs/M1_security_notes.md`**.

- [X] CSRF tokens on every state-changing form and the passkey API, plus an Origin check (`identity/csrf.py`).
- [X] Rate limiting and temporary lockout on the **password** login, per email and per IP; registration capped per IP (`identity/throttle.py`).
- [X] Password policy: 12–128 characters, common, personal-info and Have I Been Pwned checks (`identity/passwords.py`).
- [X] Account enumeration removed: decoy flow on register, dummy hash on login, identical reset responses.
- [X] Recovery codes for a lost passkey; forgot-password needs an emailed code **and** a recovery code (`identity/recovery.py`, `identity/reset.py`).
- [X] HTTPS deployment profile: `APP_ENV=production` startup check, `python app.py --https` for local testing, HSTS and `__Host-` cookie tests.
- [X] Impossible travel: IP changes logged per session; distant jumps flagged and the user emailed (`TRAVEL_ACTION=revoke` to end the session).
- [X] Randomness sources and key handling documented; every crypto call reviewed (email-code HMAC now uses a derived sub-key).
- [X] Confirmation-link expiry: N/A, there is no link; the 10-minute email-code expiry is documented instead.
- [ ] Naive-vs-defended demo and saved evidence for each item above (README §7 rule).

### 7.3 M2 — catalogue, cart, injection and input validation

Design, N/A justifications and findings: **`docs/M2_security_notes.md`**. Tests: `tests/test_m2_input_validation.py`.

- [X] **Command injection / path traversal** documented as N/A, with AST code-scan tests and live traversal requests.
- [X] **SSRF** documented as N/A (only Google and HIBP fixed https hosts); scan proves no outbound URL comes from the request.
- [X] Bounds/regression tests: quantity 1–99, email length 254, huge numbers, LIKE wildcards `%`/`_`.
- [X] Email-truncation test from the labs: 255-character address rejected, not silently truncated.
- [X] Buffer overflow / off-by-one documented as N/A, with edge tests as evidence.
- [X] Insecure-deserialization scan (no `pickle`/`yaml`); forged and tampered session cookies ignored.
- [X] Log4Shell N/A note.
- [X] **Found and fixed:** IDs above 2⁶³−1 crashed every `<int:>` route with a 500 (`converters.py`); `cart.update` accepted withdrawn products; `int()` accepted Unicode digits as quantities.
- [X] Naive-vs-defended demos with saved evidence: transcripts + screenshots in `evidence/m2/` (command injection, path traversal, SSRF, quantity/price tampering, integer overflow before/after the fix).

### 7.4 M3 — commerce, admin, logging and business logic

- [X] IDOR sweep: route ID matrix and horizontal/vertical access tests (`tests/test_m3_access_workflow.py`).
- [X] Coupon abuse: one use per account, global use limit, no stacking, alternating-code and guessing-throttle tests (`tests/test_m3_coupons_races.py`).
- [X] Race-condition tests on checkout: stock, credit and coupon under ten concurrent requests (`BEGIN IMMEDIATE`).
- [X] Workflow-bypass tests: pending MFA, direct order confirmation and admin actions (`tests/test_m3_access_workflow.py`, `tests/test_mfa.py`).
- [X] Admin **security log** page with event filtering and >5 failed-login/IP/5-minute alerts.
- [X] Admin-action audit trail with before/after values and append-only database triggers.
- [X] Help-desk identity recovery policy: no password/MFA bypass; self-service reset requires the verified email code and a recovery code (`docs/M3_helpdesk_policy.md`).
- [X] Fault-injection tests: DB failure during checkout rolls back all order effects; mail failure during login leaves no session or unusable code and can be retried (`tests/test_m3_fault_injection.py`).
- [X] **Bonus:** request-rate anomaly detection on login and checkout; checkout bursts are blocked, logged and highlighted (`identity/throttle.py`, `tests/test_m3_checkout_rate_limit.py`).
- [X] M3 local request/result evidence captured in `evidence/m3/`; test-client transcripts do not claim per-request screenshots.

### 7.5 M4 — supply chain, configuration, matrix and reports

- [X] Pin dependency versions **with hashes**, add `pip-audit`, publish the dependency SBOM, and omit unused CORS packages. See `requirements*.txt`, `docs/sbom/`, and `.github/workflows/security.yml`.
- [X] CI checks for hash-pinned dependencies and scans source for likely hardcoded secrets (`scripts/check_dependencies.py`, `scripts/secret_scan.py`). Local `pip-audit --strict` passed on the locked development environment on 22 Nov 2026; hosted CI execution is pending.
- [X] Review production misconfiguration: the seed/reset path is blocked in production, CORS is not enabled, static serving is framework-managed, and debug is off. See `docs/M4_security_design_report.md`.
- [X] Document software/data update integrity and review all protected-app session writes in the M4 Security Design Report.
- [X] Write the Security Design Report, full Security Coverage Matrix, and Attack Evidence Report (`docs/security_coverage_matrix.md`, `docs/M4_*_report.md`). The Red Team report remains a fill-in template until the six-person exercise occurs.
- [ ] Run the six-person Red/Blue exercise and replace `docs/M4_red_team_report.md` with actual findings, fixes, and retest evidence.
- [X] Prepare a 12-minute demo script (`docs/M4_demo_script.md`); refresh project status after each integration review.

---

## 8. Course deliverables and deadlines

| Deliverable                                         | Owner                     | Status                                                                                                    |
| --------------------------------------------------- | ------------------------- | --------------------------------------------------------------------------------------------------------- |
| Source in Git, meaningful commits from every member | all                       | 🟡 repository exists; confirm each member's contributions and complete team review                        |
| README: setup, test accounts, one-page architecture | M4                        | ✅ this file                                                                                              |
| Security Coverage Matrix                            | all, each owns their rows | 🟡 consolidated matrix drafted; per-topic course demos/evidence still have gaps                           |
| Naive-vs-defended demo for every topic              | each topic owner          | 🟡 `naive/` app exists; per-topic evidence pending                                                      |
| Self-test with lab tools + kept evidence            | all                       | ❌                                                                                                        |
| Red Team vs Blue Team exercise + findings report    | 3 Red / 3 Blue            | ❌                                                                                                        |
| Security Design Report                              | M4 lead, all contribute   | 🟡 draft in `docs/M4_security_design_report.md`; confirm team/instructor details and final layout       |
| Attack Evidence Report                              | all                       | 🟡 evidence index in `docs/M4_attack_evidence_report.md`; M1 evidence and current rerun outputs pending |
| Red Team Penetration Test Report                    | Red members               | ❌ exercise not run; template in `docs/M4_red_team_report.md`                                           |
| Live demo (10–15 min) + individual Q&A             | all                       | 🟡 script in `docs/M4_demo_script.md`; rehearsal and individual Q&A pending                             |

**Deadlines from the brief:** Week 9 Phase 1 (requirements, design, threat model, first defended version) → Week 10 Phase 1 discussion (5 marks) → Week 14 Phase 2 (15 marks: complete site, matrix, reports, Red Team, demo).

---

## 9. Design decisions and trade-offs

- **Network binding is off by default.** It logs people out when they move between Wi-Fi and mobile data; User-Agent binding stays on. Enable with `SESSION_BIND_IP=1` for higher assurance. The planned replacement is IP-change logging + alert (section 7.2).
- **A fingerprint mismatch revokes the session for everyone** (fail closed): the real user logs in again, the thief gets nothing.
- **Google sign-in skips our second factor.** Google applies its own MFA and there is no local password to phish. A linked account can therefore be entered both ways — be ready to defend this in Q&A.
- **Auto-linking by email** happens only to a *confirmed* local account and only when Google reports `email_verified: true`; unconfirmed squatters are handled safely.
- **Email codes are weaker than passkeys** (email can be phished/intercepted). They are offered because the brief asks for email MFA; passkeys are recommended.
- **Binding and CSP are defence in depth.** User-Agent/IP are not secrets; HTTPS, HttpOnly and XSS defences cover the rest.
- **Email confirmation is merged into two-step setup** — one code proves the address and confirms the account.
- **Dev-mode email prints to the console** — set `SMTP_HOST` for real delivery.
- **Passkeys need `localhost`**, not `127.0.0.1`, and a modern browser.

---

## 10. Tests

```bash
python -m pip install --require-hashes -r requirements-dev.txt  # once
python tests/smoke_test.py               # 44  features end to end
python tests/test_checkout_transaction.py # checkout re-reads price inside transaction
python tests/test_m3_access_workflow.py   # IDOR, admin authorization, pending MFA
python tests/test_m3_coupons_races.py     # coupon policy + stock/credit/coupon concurrency
python tests/test_m3_admin_audit.py       # admin audit, filters, alerts, immutability
python tests/test_m3_checkout_rate_limit.py # checkout burst limits and admin alerts
python tests/test_m3_fault_injection.py   # rollback and mail-retry behavior
python evidence/m3/capture.py             # local naive-vs-defended transcripts
python tests/test_sessions.py            # sessions, legacy schema upgrades, row preservation, --rb reset
python tests/test_m1_hardening.py        # 108 CSRF, lockout, password policy, enumeration, recovery, reset, travel, HTTPS, regressions
python tests/test_mfa.py                 # 61  pending login, codes, squatting, lockout, mail failure
python tests/test_passkeys.py            # 37  WebAuthn: phishing, replay, clone, wrong user
python tests/test_google.py              # 51  state/nonce/PKCE, linking, local MFA, pre-hijack
python tests/test_injection_xss.py       # 45  SQLi/XSS static scan + live payloads + CSP
python tests/test_mailer.py              # 30  .env, real TLS SMTP, failures
python tests/test_m2_input_validation.py # 51  cmd injection, traversal, SSRF, deserialization scans; bounds
```

Dependencies are locked with hashes. For a clean installation use `python -m pip install --require-hashes -r requirements.txt` (runtime) or `python -m pip install --require-hashes -r requirements-dev.txt` (runtime plus development tools). The `.in` files are the editable version constraints; regenerate locks with `pip-compile --generate-hashes --output-file requirements.txt requirements.in` and `pip-compile --allow-unsafe --generate-hashes --output-file requirements-dev.txt requirements-dev.in`. Run `python scripts/check_dependencies.py`, `python scripts/secret_scan.py`, and `python -m pip_audit --strict`. Update the SBOM in `docs/sbom/` whenever the runtime lock changes.

No server needed; suites use the Flask test client and temporary databases. The SQLi/XSS static scan covers root and feature-package `.py` files but deliberately skips `tests/` and `naive/`, so the vulnerable demo cannot weaken the real checks.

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
- **Google login troubleshooting and fix:** inspected OAuth callback and audit logs. The token exchange succeeded, but Google ID-token verification rejected the `iat` as `token_issued_in_future`; the local clock was about two seconds behind Google's HTTP date and the verifier allowed zero skew. Added a 60-second `ID_TOKEN_CLOCK_SKEW_SECONDS` tolerance without disabling signature, issuer, audience, expiry, state, nonce, or MFA checks.
- **Diagnostics and verification:** added stage-specific safe OAuth diagnostics to the server log and `security_events.detail`; provider error codes/statuses and known ID-token error categories are recorded without tokens, authorization codes, or secrets. Used the HTTPS profile with the exact `localhost` callback and secure cookies. Two end-to-end Google logins then succeeded: one with passkey MFA and one with email MFA; `tests/test_google.py` passes all 51 checks.
- **Enabled/disabled settings:** local test used `python app.py --https`, `GOOGLE_REDIRECT_URI=https://localhost:5000/auth/google/callback`, `WEBAUTHN_ORIGIN=https://localhost:5000`, and `SESSION_COOKIE_SECURE=1`. Debug mode remained off; no token/MFA checks or Google Cloud settings were disabled/changed. Windows Time was found stopped but was not reconfigured. The temporary server was stopped after verification.
- **Database upgrades and reset:** startup now checks for known older auth/session/M3 schema and applies safe, row-preserving updates. Fresh and reset databases are built from `schema.sql`. `python app.py --rb` explicitly drops and reseeds the database; it is destructive.
- **Selected M1 fixes integrated with M3:** retained database-backed MFA challenges and checkout throttling; reset per-email login failures after a correct password without resetting the per-IP spray count; reject overlong login credentials; invalidate pending MFA logins after password changes/resets; mask the entered email in registration decoys; and return explanatory CSRF errors. No schema change was needed.

### John

- **Authentication hardening:** added CSRF and Origin checks, login/registration throttling, password-strength and breach checks, account-enumeration protections, recovery codes, and verified password reset.
- **Sessions and deployment:** added production configuration checks, HTTPS cookie/HSTS settings, session IP-change auditing, and impossible-travel alerts with optional revocation.
- **Database schema additions:** added definitions for recovery codes and session metadata. The previous additive migration approach is superseded: the full schema now lives in `schema.sql`, and app startup does not alter existing databases.
- **Testing and documentation:** added and updated the security/MFA/session test suites and security notes. The README documents the stale-database errors, the safe migration behavior, and that `init-db` drops and recreates tables. The current test total is 380.

### Mohamed Hesham

Guided Mohamed Ashraf

### Mohamed Ashraf

- **Application and baseline defenses:**
  Built out the SecureShop Flask/SQLite store, its deliberately vulnerable `naive/` demo.
- **Storefront refresh:** replaced the basic catalogue view with a more structured shop hero, search and category filters, accessible product cards, category artwork, improved empty states, and an expanded product-detail layout. Updated the shared header/footer and added responsive CSS for mobile, tablet, and desktop.
- **Password compatibility:** added `identity/password_hash.py` as the shared hashing wrapper. The app now uses scrypt when `hashlib.scrypt` is available and falls back to salted PBKDF2-SHA256 with 600,000 iterations. All password, MFA, recovery, reset, account, Google-login, and database seed paths use the wrapper.
- **Server improvements:** added `--port` support to `app.py`, allowing the development server port to be overridden while keeping port 5000 as the default.
- **Tests and security documentation:** updated `test_m1_hardening.py` to verify recovery-code hashes for both supported algorithms and clarified the scrypt/PBKDF2 fallback in `README.md` and `docs/M1_security_notes.md`.
- **UI development guidance:** added `AGENTS.md`, the DMCTN Cursor Taste Gate, and brand, redesign, and taste skill documents. These files require design-read, responsive, accessibility, and anti-generic-AI checks before frontend implementation.
- **Documentation cleanup:** converted the non-English instructional prose in the Cursor rule, prompt example, and UI skill documents to English while preserving technical names, routes, and commands.
- **M3 security hardening, tests, and evidence:**

  - Hardened checkout, coupon handling, MFA workflows, and admin access; added transactional checks, audit logging, and checkout-burst controls.
  - Added tests for IDOR, coupon reuse/stacking and races, concurrent checkout, MFA workflows, admin auditing, and rollback/failure handling.
  - Added the M3 security coverage matrix and help-desk recovery policy; updated the README and project summary with M3 status.
  - Added a local evidence runner, 19 naive/defended transcripts, and browser captures. Normalized captured HTML and refreshed the admin security-log transcript; no application behavior or PNG screenshots changed in that evidence refresh.

### Omar Ahmed

- **M4 supply-chain checks:** added hash-pinned runtime and development dependency locks, a dependency-lock validator, a source secret scanner, and an SPDX SBOM generator/inventory.
- **CI security workflow:** added `.github/workflows/security.yml` to check dependency pins and hashes, scan for likely secrets, verify the SBOM, install hash-locked development dependencies, run `pip-audit`, and check patch formatting. Local dependency auditing is documented as passing; hosted CI still needs to run.
- **Production database safeguards:** updated `db.py` so production startup does not seed demo accounts and production reset/initialization commands are refused.
- **M4 documentation and evidence:** added the Security Design, Attack Evidence, and Red Team report drafts, the consolidated Security Coverage Matrix, and a 12-minute demo script. The Red/Blue exercise and its actual findings remain to be completed by the team.

### Omar Gaafar

- **M2 input validation:** added `tests/test_m2_input_validation.py` (51 checks): AST scans proving no command injection, path traversal, SSRF or insecure deserialization paths, plus live bounds tests for IDs, quantities, search text, email length and coupon codes.
- **Fixes:** bounded `<int:>` URL converter so oversized IDs return 404 instead of crashing with `OverflowError` (`converters.py`); strict ASCII quantity parsing and withdrawn-product handling in `cart/cart.py`.
- **Docs:** `docs/M2_security_notes.md` with matrix rows, N/A justifications, findings and demo steps.
- **Evidence:** `evidence/m2/` holds naive-vs-defended request/response transcripts and screenshots for every M2 demo, reproducible with `evidence/m2/capture.py`.
