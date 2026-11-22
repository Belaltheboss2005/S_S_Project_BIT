# SecureShop: Who Pushes What, and When

Assumption: you start tomorrow (Thu 19 Nov 2026) and have one week for the baseline. If your Phase 1 deadline is closer, squeeze Days 1-2 into one day; the order matters more than the dates.

Rules so Git history is meaningful for grading (every member needs real commits):
- Each person commits **only their own files**, in the small commits listed below (one commit per row group, not one giant commit).
- Work on a branch (`feat/<name>`), open a PR, someone else reviews and merges. Reviewing counts as understanding the code, which the Q&A will test.
- Always `git pull` before you push.

> **Layout update (20 Nov 2026):** the feature modules were moved into the
> folders listed in the Ownership table below (`identity/`, `catalog/`, `cart/`,
> `commerce/`, `administration/`, `services/`). The dated push schedule still
> uses the original flat filenames from when the plan was written; when a row
> says `auth.py`, read that as `identity/auth.py`, `mailer.py` as
> `services/mailer.py`, and so on. Root plumbing (`app.py`, `config.py`,
> `db.py`, `schema.sql`) did not move. The deliberately vulnerable demo twin is
> in `naive/`.

## Ownership

| Member | Area | Files |
|---|---|---|
| **M1** | Foundation, accounts, sessions | root: `app.py`, `config.py`, `db.py`, `schema.sql`, `requirements*.txt`, `.gitignore`; `identity/` (`sessions.py`, `auth.py`, `account.py`, `mfa.py`, `google_login.py`); `services/mailer.py`; templates: `base.html`, `register.html`, `confirm_sent.html`, `login.html`, `account.html`, `error.html`, `static/style.css` |
| **M2** | Catalogue and cart | `catalog/catalog.py`, `cart/cart.py`, templates: `index.html`, `product.html`, `cart.html` |
| **M3** | Coupons, checkout, orders | `commerce/marketing.py`, `commerce/orders.py`, `identity/passkeys.py`, `static/js/passkey.js`, `templates/mfa_passkey.html`, templates: `newsletter.html`, `checkout.html`, `order.html`, `orders.html` |
| **M4** | Admin, docs, tests, supply chain and reports | `administration/admin.py`, `templates/admin/*`, `tests/*`, `README.md`, `TIMELINE.md`, dependency locks, CI and security reports |

## Push schedule

Order is dictated by imports: `auth.py` and `db.py` come first (everyone imports them), `cart.py` before `orders.py`, and `app.py` + `base.html` last because they reference every module.

| Day | Date | Who | Push (commit message) | Files | Depends on |
|---|---|---|---|---|---|
| 1 | Thu 19 Nov, morning | **M1** | `chore: project skeleton and config` | `requirements.txt`, `.gitignore`, `config.py` | nothing |
| 1 | Thu, morning | **M1** | `feat(db): schema, connection helper, seed data` | `schema.sql`, `db.py` | skeleton |
| 1 | Thu, afternoon | **M1** | `feat(auth): registration, confirmation, login, logout, decorators` | `auth.py` | `db.py` |
| 1 | Thu, evening | **M1** | `feat(ui): auth pages` | `templates/register.html`, `confirm_sent.html`, `login.html` | `auth.py` |
| 1 | Thu, afternoon | **M2** | `feat(catalog): list, search, filter, detail` | `catalog.py` | `db.py` (pull M1 first) |
| 1 | Thu, evening | **M2** | `feat(ui): catalogue pages` | `templates/index.html`, `product.html` | `catalog.py` |
| 1 | Thu, evening | **M4** | `feat(admin): users, products, coupons` | `admin.py` | `db.py`, `auth.py` |
| 2 | Fri 20 Nov, morning | **M2** | `feat(cart): session cart with qty validation and coupon apply` | `cart.py` | `db.py` |
| 2 | Fri, afternoon | **M2** | `feat(ui): cart page` | `templates/cart.html` | `cart.py` |
| 2 | Fri, morning | **M4** | `feat(ui): admin templates` | `templates/admin/dashboard.html`, `users.html`, `products.html`, `product_form.html`, `coupons.html` | `admin.py` |
| 2 | Fri, afternoon | **M3** | `feat(marketing): newsletter signup issues single-use coupon` | `marketing.py` | `db.py` |
| 2 | Fri, evening | **M3** | `feat(orders): transactional checkout, confirmation, history` | `orders.py` | `auth.py`, `cart.py` (must be merged) |
| 2 | Fri, evening | **M1** | `feat(account): profile update and password change` | `account.py` | `auth.py` |
| 3 | Sat 21 Nov, morning | **M3** | `feat(ui): newsletter, checkout and order pages` | `templates/newsletter.html`, `checkout.html`, `order.html`, `orders.html` | `orders.py`, `marketing.py` |
| 3 | Sat, morning | **M1** | `feat(ui): account and error pages` | `templates/account.html`, `error.html` | `account.py` |
| 3 | Sat, midday | **M1** | `feat(ui): base layout, responsive stylesheet` | `templates/base.html`, `static/style.css` | all blueprints exist (nav links to all of them) |
| 3 | Sat, midday | **M1** | `feat(app): app factory, blueprint registration, error handlers` | `app.py` | **everything above merged**: first point the app can start |
| 3 | Sat, afternoon | **M4** | `test: end-to-end smoke test` | `tests/smoke_test.py` | `app.py` |
| 3 | Sat, evening | **M4** | `docs: README and ownership timeline` | `README.md`, `TIMELINE.md` | `app.py` |

## Phase 2a: session hardening (cookie theft protection)

Push after the baseline is merged. Pull first; these change files other members own, so each change is a small, separate PR reviewed by the file's owner.

| Order | Who | Push (commit message) | Files | Notes |
|---|---|---|---|---|
| 1 | **M1** | `feat(config): session lifetime and binding settings` | `config.py` | adds `AUTH_*` and `SESSION_BIND_IP` |
| 2 | **M1** | `feat(db): sessions and security_events tables` | `schema.sql` | everyone re-runs `flask --app app init-db` |
| 3 | **M1** | `feat(sessions): server-side sessions bound to client, rotation, revocation` | `sessions.py` (new) | depends on schema |
| 4 | **M1** | `feat(auth): use bound sessions, real logout, auth audit events` | `auth.py` | depends on `sessions.py` |
| 5 | **M1** | `feat(app): auth cookie name, optional proxy support, ts filter` | `app.py` | |
| 6 | **M1** | `feat(account): revoke other sessions on password change, session list` | `account.py`, `templates/account.html` | depends on `auth.py` |
| 7 | **M4** | `feat(admin): revoke sessions when a user is disabled or re-roled` | `admin.py` | M4's file, one small edit; M1 reviews |
| 8 | **M4** | `test: cookie theft scenarios` | `tests/test_sessions.py` | depends on 1-7 |
| 9 | **M4** | `docs: session security section` | `README.md`, `TIMELINE.md` | |

## Phase 2b: SQLi, XSS, two-step login (email code or passkey) and Google login

Push after Phase 2a. Order follows imports: `app.py` imports every new module, so it goes in last; until then the app will not start, which is expected.

New files and who owns them: **M1** `mailer.py`, `mfa.py`, `templates/mfa_choose.html`, `templates/mfa_email.html` · **M3** `passkeys.py`, `static/js/passkey.js`, `templates/mfa_passkey.html` · **M2** `google_login.py` · **M4** `tests/helpers.py`, `tests/test_mfa.py`, `tests/test_passkeys.py`, `tests/test_google.py`, `tests/test_injection_xss.py`.

| Order | Who | Push (commit message) | Files | Depends on |
|---|---|---|---|---|
| 1 | **M1** | `feat(config): network check off by default; MFA, WebAuthn, Google, SMTP settings` | `config.py`, `requirements.txt` | nothing |
| 2 | **M1** | `feat(db): MFA and Google columns, email_codes and passkeys tables` | `schema.sql` | 1 (everyone re-runs `flask --app app init-db`) |
| 3 | **M1** | `feat(mail): mailer with SMTP and dev-console mode` | `mailer.py` | 1 |
| 4 | **M1** | `feat(auth): password step creates pending login; finish_login is the only session creator` | `auth.py` | 2, 3 |
| 5 | **M1** | `feat(mfa): email codes, enrolment with email proof, method switching` | `mfa.py`, `templates/mfa_choose.html`, `templates/mfa_email.html` | 4 |
| 6 | **M3** | `feat(passkeys): WebAuthn registration and verification endpoints` | `passkeys.py` | 5 |
| 7 | **M3** | `feat(ui): passkey page and browser script` | `templates/mfa_passkey.html`, `static/js/passkey.js` | 6 |
| 8 | **M2** | `feat(google): OpenID Connect login with state, nonce, PKCE and safe linking` | `google_login.py` | 4 |
| 9 | **M2** | `fix(catalog): escape LIKE wildcards, document the bound-parameter rule` | `catalog.py` | nothing |
| 10 | **M1** | `feat(ui): two-step settings on account page, Google buttons` | `templates/account.html`, `templates/login.html`, `templates/register.html` | 5, 8 |
| 11 | **M1** | `feat(app): register new blueprints, CSP and security headers` | `app.py` | 5-8 (first point the app starts again) |
| 12 | **M4** | `test: shared helpers, update smoke and session tests for two-step login` | `tests/helpers.py`, `tests/smoke_test.py`, `tests/test_sessions.py` | 11 |
| 13 | **M4** | `test: MFA, passkeys, Google, SQLi and XSS suites` | `tests/test_mfa.py`, `tests/test_passkeys.py`, `tests/test_google.py`, `tests/test_injection_xss.py` | 12 |
| 14 | **M4** | `docs: README with architecture, security status and roadmap` | `README.md`, `TIMELINE.md` | 13 |

## Phase 2c: real Gmail email, registration = MFA setup, Google button

Push after Phase 2b. Replaces the "confirm your email" link with the emailed setup code, adds real Gmail sending, and makes the Google button always visible.

| Order | Who | Push (commit message) | Files | Depends on |
|---|---|---|---|---|
| 1 | **M1** | `feat(config): .env loader and Gmail SMTP settings` | `config.py`, `.env.example` | nothing (`.env` stays git-ignored) |
| 2 | **M1** | `feat(mail): STARTTLS/SSL SMTP, error handling, send-test-mail command` | `mailer.py` | 1 |
| 3 | **M1** | `feat(db): drop confirm_token` | `schema.sql` | nothing (everyone re-runs `flask --app app init-db`) |
| 4 | **M1** | `feat(auth): register goes straight to two-step setup, anti-squatting; remove confirm link` | `auth.py` | 2, 3 |
| 5 | **M1** | `feat(mfa): setup confirms the account, mail failures handled` | `mfa.py`, `templates/mfa_choose.html` | 4 |
| 6 | **M2** | `fix(google): button always visible, friendly message when not configured` | `google_login.py`, `templates/login.html`, `templates/register.html` | 4 |
| 7 | **M1** | `chore(app): register mail CLI command` | `app.py` | 2 |
| 8 | **M4** | `test: mailer suite against a TLS SMTP server; update registration tests` | `tests/test_mailer.py`, `tests/helpers.py`, `tests/smoke_test.py`, `tests/test_mfa.py`, `tests/test_google.py`, `tests/test_injection_xss.py` | 1-7 |
| 9 | **M4** | `docs: Gmail App Password and Google OAuth walkthroughs` | `README.md`, `TIMELINE.md` | 8 |

Whoever owns the shop Gmail creates the App Password once and shares it with teammates privately (not in chat history, Git, or screenshots). Each person puts it in their own local `.env`.

## Phase 3: remaining roadmap (see README section 6)

Suggested owners; adjust in the first team meeting. Each item is its own small commit plus a Coverage Matrix row and a naive-vs-defended demo.

| Member | Items |
|---|---|
| **M1** | login rate limiting and lockout, password policy and breach check, confirmation-link expiry, recovery codes for passkey loss, CSRF tokens, cryptography and HTTPS profile |
| **M2** | command injection / path traversal / SSRF evidence and code-scan tests, input-validation and bounds tests |
| **M3** | IDOR and access-control sweep, coupon abuse and race-condition tests, admin security-log page and alerts, exceptional-condition (fault injection) tests |
| **M4** | supply chain (pinning, audit, SBOM), misconfiguration review, Security Coverage Matrix, Security Design Report, Attack Evidence Report, Red Team report, demo script |

M4 implementation snapshot (22 Nov 2026): hash-locked requirements and CI checks, source secret scan, dependency inventory, production reset guard, consolidated matrix, design/evidence report drafts, and demo script are present. The M4 Red Team report is a template until the required six-person exercise is run; CI/audit and live deployment checks must be recorded by the team.

## Integration checkpoints

- **Sat afternoon (all four together):** `pip install -r requirements.txt`, `python app.py`, click through every feature, run `python tests/smoke_test.py`. Fix integration bugs in small commits by whoever owns the file.
- **Sun 22 Nov:** each person manually tries to break *their own* feature with odd input (negative quantities, huge numbers, skipping steps, hitting URLs while logged out). Note findings; this feeds the Security Coverage Matrix.

## What comes next (after the baseline)

Once the baseline is merged, security work is split by topic so every member still owns code. A suggested split:

| Member | Phase 2 topics (from your course list) |
|---|---|
| M1 | Authentication failures: brute force, credential stuffing, MFA, session hijacking/replay, SIM-swap and help-desk flows |
| M2 | Injection (SQLi, command, path traversal), stored XSS, IDOR on cart and products |
| M3 | Broken access control, insecure design (coupon/checkout abuse, race conditions), logging and alerting |
| M4 | Security misconfiguration, supply chain, deserialization, hardcoded secrets, cryptography, exceptional conditions, SSRF, plus the Coverage Matrix and reports |

For each topic the project requires a naive version where the attack works, and your defended version where it fails, so keep the naive demo code on a separate branch or in a `demos/` folder rather than in the main app.
