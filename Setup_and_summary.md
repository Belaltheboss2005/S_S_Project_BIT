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
- Sign in with an emailed code or a (passkey(not working at the moment)).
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

### Security features

- Parameterized SQLite queries and bounded route IDs.
- Jinja autoescaping, a restrictive Content Security Policy, and generic error responses.
- CSRF tokens and Origin checks on state-changing operations.
- HttpOnly, SameSite, Secure, and `__Host-` session-cookie protections when HTTPS is enabled.
- Server-side opaque session tokens with rotation, expiry, revocation, and audit events.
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

### Database reset

To deliberately discard and recreate a disposable database:

```powershell
flask --app app init-db
```

Warning: `init-db` drops existing tables and data. Do not use it on a database containing work you need to preserve.

At application startup, `db.migrate_auth_schema()` also applies additive fixes for known authentication schema changes. It preserves existing rows and adds missing session fields or the recovery-code table.

## 6. Test accounts (Not working)

| Role | Email | Password | Store credit |
|---|---|---|---|
| Admin | `admin@secureshop.local` | `Admin#12345` | $1000.00 |
| User | `user@secureshop.local` | `User#12345` | $100.00 |

New local accounts receive $100.00 in store credit.

The demo coupon is `WELCOME10` for 10% off.

## 7. Working login flow

1. Open the registration page.
2. Create an account.
3. Choose email-code or (passkey(not working)) two-step setup.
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

Do not commit `.env`, database files, generated screenshots, credentials, App Passwords, or OAuth secrets.

## 13. Project structure

```text
app.py                    Flask app factory and security headers
config.py                 Environment and security configuration
db.py / schema.sql        SQLite connection, schema, seeds, and migrations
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
docs/                     M1/M2 security analysis
evidence/m2/              M2 attack evidence
skills/                   Repository design skills and UI guidance
```

## 14. Functions that remain to implement

The current roadmap is documented in the README and TIMELINE.

### M3 — business logic and administration

- Add an IDOR test sweep for every route that accepts user or object IDs.
- Test coupon abuse, repeated use, stacking, and alternating-code replay.
- Test checkout races for stock, credit, and coupon reservations.
- Test workflow bypasses, including MFA pending state and checkout/admin step skipping.
- Add an admin security-log page with failure-burst and hijack alert thresholds.
- Audit every administrative action for repudiation: who changed what and when.
- Add a verified-identity help-desk recovery policy.
- Add database-error and mail-failure fault-injection tests.
- Consider bot, request-rate, and timing-anomaly checks.

### M4 — supply chain and course deliverables

- Pin dependencies with hashes.
- Add `pip-audit`.
- Publish an SBOM or dependency inventory.
- Remove unused packages.
- Add CI dependency and secret-scanning checks.
- Review production misconfiguration, demo credentials, CORS, static exposure, and debug settings.
- Review software-update integrity and every session-state write.
- Create the Security Coverage Matrix.
- Write the Security Design Report.
- Write the Attack Evidence Report.
- Write the Red Team Penetration Test Report.
- Prepare the 10–15 minute live demo and individual Q&A notes.

### Evidence still needed

M1 hardening has implementations but the saved naive-versus-defended evidence for every M1 item is not complete. Team members should add a request, result, and screenshot or transcript for each matrix row.

## 15. Recommended team split

| Member | Primary responsibility |
|---|---|
| M1 | Authentication, sessions, MFA, mail, passkeys, app configuration |
| M2 | Catalogue, cart, injections, input bounds, Google sign-in |
| M3 | Orders, coupons, IDOR, checkout races, logging, and fault cases |
| M4 | Admin, tests, supply chain, reports, matrix, and evidence |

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

At startup, known authentication schema additions should migrate automatically. If an existing database is disposable, reset it with `flask --app app init-db`.
