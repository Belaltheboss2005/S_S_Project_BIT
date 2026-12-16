# SecureShop Setup and Project Summary

## 1. Project goal

SecureShop is a Flask and SQLite course project for **CET431 Software Security**. It combines a working e-commerce application with defensive implementations and evidence for common security weaknesses.

The project is intended to demonstrate:

- A complete store: registration, login, catalogue, cart, checkout, account, and administration.
- Multi-factor authentication through email codes and passkeys.
- Google sign-in with OAuth/OIDC protections.
- Server-side sessions, CSRF protection, password hardening, input bounds, and security headers.
- Security findings, vulnerable demonstrations, automated tests, and course documentation.

The defended application is in the project root. The deliberately vulnerable demonstration is isolated in `naive/` and runs on a separate port.

## 2. Features that work now

### Customer-facing features

- Register and log in with a local account.
- Confirm registration and complete two-step verification.
- Sign in with an emailed code or a passkey.
- Optionally sign in with Google.
- Search and filter the product catalogue.
- View product details and stock.
- Add, remove, and update cart quantities.
- Apply coupons, including `WELCOME10`.
- Subscribe to the newsletter and receive a single-use coupon.
- Checkout with store credit and review order history.
- Update profile information and change passwords.
- View active sessions and generate or use account recovery codes.

### Administrative features

- View and manage users.
- Add, update, and withdraw products.
- Create and manage coupons.
- Revoke sessions when a user is disabled or re-roled.
- Review the security log, including failed-login and checkout-burst alerts.
- Review append-only admin audit entries with actor, target, before/after values and IP.

### Security features

- Parameterized SQLite queries and bounded route IDs.
- Jinja autoescaping, a restrictive Content Security Policy, and generic error responses.
- CSRF tokens and Origin checks on state-changing operations.
- HttpOnly, SameSite, Secure, and `__Host-` session-cookie protections when HTTPS is enabled.
- Server-side opaque session tokens with rotation, expiry, revocation, and audit events.
- Per-account/per-IP checkout burst controls with admin-visible security-log alerts.
- Password strength, breached-password, and account-enumeration protections.
- Recovery codes and forgot-password reset using an email code plus a recovery code.
- WebAuthn passkeys bound to the expected origin and relying party.
- OAuth state, nonce, PKCE S256, signature, audience, expiry, and safe account-linking checks.
- Password hashes that use scrypt when supported and PBKDF2-SHA256 with 600,000 iterations otherwise.
- Responsive storefront layout with accessible labels, focus states, empty states, and reduced-motion support.

## 3. Requirements

Use Python 3.10 or newer.

Required runtime dependencies are listed in `requirements.txt`:

- Flask
- `py_webauthn`
- Requests
- `google-auth`

Development and test dependencies are listed in `requirements-dev.txt`.

No external database setup is required; the project uses SQLite.

## 4. Windows setup

Open PowerShell in the project directory:

```powershell
cd "D:\SUT\Soft sec\Project\S_S_Project_BIT"
python -m venv venv
.\venv\Scripts\Activate.ps1
python -m pip install --upgrade pip
python -m pip install -r requirements-dev.txt
```

If PowerShell blocks activation, use Command Prompt instead:

```bat
venv\Scripts\activate.bat
python -m pip install -r requirements-dev.txt
```

Create a local environment file:

```powershell
Copy-Item .env.example .env
```

The `.env` file is local configuration. Never commit real credentials or secret keys.

Generate a stable secret key for local use:

```powershell
python -c "import secrets; print(secrets.token_hex(32))"
```

Paste the generated value as `SECRET_KEY=` in `.env`.

For the minimum local setup, the `SECRET_KEY` and SMTP settings are optional. Email codes will be printed in the server terminal when SMTP is not configured.

## 5. Run the defended application

Start the secure application:

```powershell
python app.py
```

Open:

```text
http://localhost:5000
```

Use `localhost`, not `127.0.0.1`, for passkey and WebAuthn functionality.

Use another local port when needed:

```powershell
python app.py --port 5050
```

Start a local HTTPS instance when testing HTTPS cookies or passkeys that require a secure origin:

```powershell
python app.py --https
```

The resulting self-signed certificate will produce a browser warning.

The first start creates `instance/secureshop.db` and seeds it when necessary.

`schema.sql` is the complete schema for a new or reset database. On later starts, the app checks for known older authentication/session/M3 schema and safely adds missing tables or columns while preserving existing rows.

### Database reset

To deliberately discard and recreate a disposable database:

```powershell
flask --app app init-db
```

You can also run `python app.py --rb` to reset and reseed before the server starts.

Warning: both reset commands drop existing tables and data. Do not use them on a database containing work you need to preserve.

## 6. Test accounts

| Role | Email | Password | Store credit |
|---|---|---|---|
| Admin | `admin@secureshop.local` | `Admin#12345` | $1000.00 |
| User | `user@secureshop.local` | `User#12345` | $100.00 |

These seeded demo accounts work in an initialized local database and are prompted to enroll MFA
on first login. New local accounts receive $100.00 in store credit.

The demo coupon is `WELCOME10` for 10% off.

## 7. Working login flow

1. Open the registration page.
2. Create an account.
3. Choose email-code or passkey two-step setup.
4. If email is selected, copy the code printed in the server terminal or delivered through SMTP.
5. Complete MFA setup.
6. For later sign-ins, enter the password and complete the second factor.
7. Open the account page to change the password, switch MFA method, review sessions, or generate recovery codes.

A recovery code can replace the second factor for login. Password reset requires both the emailed code and a recovery code.

## 8. Gmail setup

To enable real email delivery:

1. Use a dedicated Gmail account.
2. Enable 2-Step Verification.
3. Create a Google App Password.
4. Copy `.env.example` to `.env`.
5. Set `SMTP_HOST`, `SMTP_PORT`, `SMTP_SECURITY`, `SMTP_USER`, `SMTP_PASSWORD`, and `MAIL_FROM_NAME`.
6. Test delivery:

```powershell
flask --app app send-test-mail you@example.com
```

Use an App Password, not the normal Gmail password. Keep it only in the local `.env` file.

## 9. Optional Google sign-in setup

Create a Google OAuth web application and add the callback intended for your local run:

```text
http://localhost:5000/auth/google/callback
https://localhost:5000/auth/google/callback
```

Set these values in `.env`:

```ini
GOOGLE_CLIENT_ID=...
GOOGLE_CLIENT_SECRET=...
GOOGLE_REDIRECT_URI=http://localhost:5000/auth/google/callback
```

The configured redirect URI must exactly match the Google Cloud registration and the protocol used by the application.

## 10. Run the vulnerable demonstration (no need to)

The vulnerable demo is for course demonstrations only. It should not be exposed to a public network.

Start it separately:

```powershell
python naive/app.py
```

Open:

```text
http://127.0.0.1:5001
```

Keep the vulnerable demo out of automated scans of the defended application. The real application and the demo have separate databases and ports.

## 11. Run the automated tests

Install development dependencies:

```powershell
python -m pip install -r requirements-dev.txt
```

Run the suites individually:

```powershell
python tests/smoke_test.py
python tests/test_sessions.py
python tests/test_m1_hardening.py
python tests/test_mfa.py
python tests/test_passkeys.py
python tests/test_google.py
python tests/test_injection_xss.py
python tests/test_mailer.py
python tests/test_m2_input_validation.py
python tests/test_m3_access_workflow.py
python tests/test_m3_coupons_races.py
python tests/test_m3_admin_audit.py
python tests/test_m3_checkout_rate_limit.py
python tests/test_m3_fault_injection.py
python evidence/m3/capture.py
```

The suites use the Flask test client and temporary databases, so a running server is not required.

## 12. Verify a teammate's environment

Before starting work or pushing a pull request:

1. Pull the latest branch.
2. Activate the virtual environment.
3. Install `requirements-dev.txt`.
4. Confirm `.env` exists locally and is ignored by Git.
5. Start `python app.py`.
6. Open `http://localhost:5000`.
7. Log in with the user or admin test account.
8. Run `python tests/smoke_test.py`.
9. Run the suite owned by your feature area.
10. Review `git status` and keep commits limited to the files you own.

Do not commit `.env`, database files, temporary captures, credentials, App Passwords, or OAuth
secrets. The browser screenshots under `evidence/m3/screenshots/` are intentional course evidence.

## 13. Project structure

```text
app.py                    Flask app factory and security headers
config.py                 Environment and security configuration
db.py / schema.sql        SQLite helpers, canonical schema, safe upgrades, and seeds
identity/                 Authentication, MFA, passkeys, OAuth, sessions, recovery
catalog/                  Product catalogue and search
cart/                     Cart and coupons
commerce/                 Orders and newsletter
administration/           Admin management
services/mailer.py        SMTP and development email delivery
templates/                Jinja pages
static/                   CSS and browser JavaScript
tests/                    Automated security and feature checks
naive/                    Deliberately vulnerable demo
docs/                     M1/M2 security analysis, M3 matrix and help-desk policy
evidence/m2/              M2 attack evidence
evidence/m3/              Local M3 naive-vs-defended request/response transcripts
evidence/m3/screenshots/  M3 browser captures for IDOR, coupon stacking and security alerts
docs/M3_security_coverage.md M3 route, test, and result matrix
docs/M3_helpdesk_policy.md   Verified-identity help-desk recovery policy
skills/                   Repository design skills and UI guidance
```

## 14. M3 completion and remaining work

M3 implementation and focused test coverage are complete on the current branch,
`feat/m3-idor-tests`. This section records the work completed and the verification actually run;
it does not claim that the full project test suite or the remaining M4/course deliverables are done.

### M3 work completed

1. **IDOR and authorization**
   - Inventoried ID-bearing product, cart, order, user, product-admin, and coupon-admin routes in
     `docs/M3_security_coverage.md`.
   - Added cross-user order ownership checks and tests: another user receives 404 for an order,
     while the owner can view it.
   - Added tests for missing IDs, cart/session scoping, and ordinary users attempting admin GET/POST
     routes, including the security log. Admin routes reject non-admin requests.

2. **Coupons**
   - Enforced and tested per-account coupon reuse limits and global use limits.
   - Prevented coupon stacking: applying another code replaces the prior discount rather than
     accumulating discounts. Tests alternate two codes six times and check that a 90% coupon cannot
     reduce the order below the configured one-coupon result.
   - Added throttling and event logging for repeated invalid coupon guesses.

3. **Checkout races and transactional behavior**
   - Tested ten concurrent checkouts against limited stock, limited account credit, and a
     single-use coupon. Each contention case commits only one valid order; stock and credit remain
     nonnegative.
   - Added a stale-price test to confirm checkout uses the current database price.
   - Added fault-injection coverage that forces order-item insertion to fail and verifies rollback
     of the order, inventory, balance, coupon use, and redemption.

4. **Workflow enforcement**
   - Tested direct access to account, checkout, orders, confirmation, and admin pages before MFA is
     completed; protected access is denied or redirected.
   - Tested that restarting MFA setup or advancing a flow without its server-side challenge state
     cannot bypass the workflow.
   - Covered stale/replayed passkey assertions and Google sign-in followed by the required local
     MFA step.

5. **Security log and admin audit**
   - Added an admin-only `/admin/security-log` page with event filtering and the time, user, event,
     IP, and result fields.
   - Highlighted repeated failed sign-ins from one IP and checkout-burst events.
   - Recorded successful admin mutations with actor, action, target, before/after values, and IP.
     SQLite triggers reject attempts to update or delete admin audit rows.

6. **Checkout burst controls**
   - Added atomic limits of 5 checkout attempts per account in 10 seconds and 30 per IP in 60
     seconds. Excess attempts are rejected and logged for the admin security log.

7. **Recovery and failure handling**
   - Documented the help-desk policy: staff must not bypass MFA or reset an account without the
     required self-service proofs.
   - Tested MFA email-delivery failure: it leaves no authenticated session or unusable code, and a
     subsequent retry can complete the flow.

8. **Documentation and evidence**
   - Updated the route/test/result matrix in `docs/M3_security_coverage.md` and the evidence index
     in `evidence/m3/README.md`.
   - Added `evidence/m3/capture.py` to generate local naive-versus-defended request/response
     transcripts using Flask test clients and temporary SQLite databases. It starts no HTTP server
     and sends no requests to external targets.
   - Generated transcripts for 19 scenarios and browser captures for IDOR, coupon stacking, and
     the admin checkout alert, including a 360px mobile capture. Not every automated test request
     has an individual screenshot.
   - Verified the security-log page at 360px: the page does not overflow horizontally and the
     table scrolls within its own container.

### Focused verification completed

| Test command | Assertions passed |
|---|---:|
| `python tests/test_m3_access_workflow.py` | 27 |
| `python tests/test_m3_coupons_races.py` | 18 |
| `python tests/test_m3_admin_audit.py` | 7 |
| `python tests/test_m3_checkout_rate_limit.py` | 8 |
| `python tests/test_m3_fault_injection.py` | 6 |
| `python tests/test_checkout_transaction.py` | 1 |
| `python tests/test_mfa.py` | 60 |
| `python tests/test_m1_hardening.py` | 95 |
| **Total** | **222** |

The evidence capture runner completed successfully, and `git diff --check` passed. The full
project-wide test suite was not run. No commit was created; changes remain on
`feat/m3-idor-tests`, together with pre-existing uncommitted project changes.

### M4 — supply chain and course deliverables

- **Implemented in the M4 snapshot:** hash-locked runtime/dev dependency files, `pip-audit` CI step, SPDX runtime inventory, dependency pin and source-secret checks, production reset/seed guard, misconfiguration/session review, consolidated Security Coverage Matrix, Security Design and Attack Evidence report drafts, and 12-minute demo script. The local hash-enforced installation succeeded, the secret scan and lock checks passed, and `pip-audit --strict` reported no known vulnerabilities on 22 Nov 2026.
- **Still requires team execution:** run hosted CI, confirm the final production deployment, capture any missing M1 naive-vs-defended evidence, assign the six Red/Blue roles, conduct the exercise, and replace the Red Team report template with actual findings and retests.

### Evidence still needed

M1/M2 course-wide evidence and the formal reports/demonstration are not complete. M3-specific
request/result transcripts are present; complete the remaining course evidence and team
deliverables listed in `README.md` and `TIMELINE.md`.

## 15. Project team and technical ownership

The project team has exactly 3 Red Team and 3 Blue Team members.

| Team | Member | Primary responsibility |
|---|---|---|
| Red Team | Belal Mahmoud | Authentication, session, OAuth, and MFA attack coverage |
| Red Team | John Nabil | Identity, configuration, and recovery attack coverage |
| Red Team | Omar Ahmed Mohamed | Supply-chain, deployment, reporting, and adversarial testing |
| Blue Team | Mohamed Ashraf | Application features, commerce logic, MFA workflow, and storefront defenses |
| Blue Team | Mohamed Hesham | Technical guidance and Blue Team defense review |
| Blue Team | Omar Mohamed Gaafar | Catalogue, cart, input validation, and Blue Team fixes |

Each unfinished item should receive a separate commit, a Security Coverage Matrix row, and a naive-versus-defended demonstration where applicable.

## 16. Git workflow

```powershell
git switch -c feat/<name>-<feature>
git pull
# Make focused changes in owned files
git status
git add <files>
git commit -m "feat: describe the change"
git push -u origin feat/<name>-<feature>
```

Open a pull request and ask a teammate who owns or understands the affected files to review it.

Do not rewrite existing commits or merge a different member's work over their changes.

## 17. UI development workflow

For frontend or UI changes:

1. Read `AGENTS.md`.
2. Follow `.cursor/rules/dmctn-taste-gate.mdc`.
3. Produce the design read, taste direction, UI plan, pre-flight checks, and PASS/FAIL verdict before editing.
4. Keep existing routes and functionality intact.
5. Support 360 px, 768 px, and 1280 px layouts.
6. Include loading, empty, error, success, keyboard, focus, and reduced-motion states.
7. Run the relevant Flask tests after implementation.

The repository's `skills/` directory contains additional brand, redesign, and design-taste guidance.

## 18. Troubleshooting

### The app cannot start

- Confirm the virtual environment is active. (optional)
- Reinstall dependencies with `python -m pip install -r requirements-dev.txt`.
- Confirm no earlier process is already using port 5000.
- Use `python app.py --port 5050` to test on another port.

### Passkeys do not work

- Use `http://localhost:5000`, not `127.0.0.1`.
- Use HTTPS for a real deployed domain.
- Confirm `WEBAUTHN_RP_ID` and `WEBAUTHN_ORIGIN` match the deployed origin.
- Use a modern browser and a virtual/hardware authenticator.

### Email codes are missing

- With no SMTP settings, read `[DEV MAIL]` output in the server terminal.
- For Gmail, verify the App Password and `SMTP_*` values.
- Run `flask --app app send-test-mail you@example.com`.

### Google callback mismatch

- Confirm the authorized callback in Google Cloud matches `GOOGLE_REDIRECT_URI` exactly.
- Confirm scheme, host, port, and path are identical.
- Add both HTTP and HTTPS callback URIs in Google Cloud only if both profiles are intentionally supported.

### Stale database errors

When launched with `python app.py`, known schema additions are applied automatically and preserve existing rows. Use `python app.py --rb` or `flask --app app init-db` only if you intend to erase and reseed the database.
