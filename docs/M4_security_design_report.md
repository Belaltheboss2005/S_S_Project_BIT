# SecureShop Security Design Report

**Course:** CET431 Software Security, Fall 2026  
**System:** SecureShop, Flask and SQLite teaching e-commerce application  
**Revision:** M4 working draft, 22 November 2026  
**Status:** Technical design and repository evidence are assembled. Team attribution, deployment details, live Red Team findings, and instructor rubric sign-off must be supplied by the project team before submission.

## Executive summary

SecureShop is a small online shop built to demonstrate both an application and a security case for that application. It includes a deliberately vulnerable twin under `naive/`, kept separate from the defended Flask app. The protected system uses server-side authorization, parameterized SQLite queries, MFA, CSRF checks, content security policy, database-backed sessions, and transactional checkout. Its evidence includes focused test scripts and local request/result transcripts. The M1–M3 design and evidence are documented in the accompanying security notes and coverage matrix.

The most important design choice is to keep authority on the server. A browser may carry an opaque session token, a temporary challenge token, or cart preferences, but it does not determine the user's role, the validity of a second factor, product price, remaining stock, or final order total. The server resolves those values from current database state and repeats critical reads inside the checkout transaction.

M4 adds a pinned, hash-verified dependency installation path; dependency auditing; a source secret scan in CI; an SBOM inventory; production reset/seed protection; and consolidated security reports. These checks reduce accidental supply-chain and deployment mistakes but are not substitutes for reviewing dependency advisories, scanning Git history, or running the project on its actual production host.

## 1. System purpose and scope

SecureShop is a course-scale catalogue, cart, account, and checkout application. The protected app runs with `python app.py` on localhost port 5000. The naive demonstration has its own Flask app and database on port 5001. The naive app is intentionally unsafe and must only run on the local machine during demonstrations. The two apps are not intended to share a database or import path.

### In scope

- Account registration, password login, email MFA, passkeys, Google sign-in, password reset, recovery codes, and authenticated sessions.
- Product catalogue and search, cart and coupon handling, checkout, store credit, orders, admin operations, security events, and administrative audit events.
- SQLite schema setup and known schema upgrades, application configuration, dependency installation, source-level secret checks, test suites, and the naive-vs-defended demonstration.

### Out of scope / not demonstrated

- A deployed public production instance, external penetration test, cloud/IAM boundary, reverse-proxy configuration, real SMTP account, or real Google OAuth client.
- Physical security, endpoint compromise, malicious package maintainer compromise, availability against volumetric denial of service, or a formal privacy/legal assessment.
- A completed six-person Red/Blue exercise. The repository describes four implementation owners; the six-person course requirement still needs real team assignments.

## 2. Architecture and trust boundaries

The browser communicates with a Flask application. Flask blueprints divide identity, catalog, cart, commerce, and administration. The application uses SQLite for users, products, orders, coupons, authentication challenges, sessions, security events, and admin audit records. Static assets and Jinja templates are served by Flask. Optional outbound integrations are constrained to Google OAuth endpoints, the Have I Been Pwned password range endpoint, and configured SMTP.

```text
Untrusted browser
  | HTTPS in production; same-origin forms/API; opaque cookies
  v
Flask application
  |-- identity: password, MFA, OAuth, passkeys, reset, sessions
  |-- catalog/cart: bounded input, session preferences, DB-derived prices
  |-- commerce: transactional orders, coupon and stock constraints
  |-- administration: role-gated changes, append-only audit events
  |-- templates/static: autoescape, CSP, local assets
  v
SQLite database (parameterized queries; transactions; constraints/triggers)

Fixed outbound boundaries: Google token/identity endpoints, HIBP range API,
configured SMTP server. No request parameter chooses an outbound URL.
```

Trust boundaries are: (1) browser to app, where cookies and submitted fields are untrusted; (2) app to database, where parameter binding and transactions protect query and state integrity; (3) app to external identity/password/email providers, where endpoints are fixed and TLS verification is used; and (4) developer/deployment pipeline to runtime, where environment secrets and hash-locked dependencies are expected.

The naive twin is a separate teaching trust domain. It deliberately removes defenses, uses a separate database, and must never be deployed or treated as a fallback.

## 3. Assets and security objectives

| Asset | Security objective | Main controls |
|---|---|---|
| User credentials and recovery factors | Keep plaintext credentials out of storage/logs; limit guessing and reset takeover | Salted password hashes, login throttles, MFA, recovery codes, two-proof reset |
| Authentication/session authority | Prevent forgery, replay, fixation, stale privilege | Opaque high-entropy session token; DB hash and revocation; rotation and expiry; UA binding; challenge state stored server-side |
| Orders, credit, stock, coupons | Preserve ownership and consistent balances/inventory | Owner-scoped queries; conditional writes; `BEGIN IMMEDIATE`; constraints; idempotency/uniqueness for coupon use |
| Admin controls | Limit privileged actions and provide accountability | Role gate; self-change restrictions; before/after audit; append-only triggers |
| User-supplied content | Prevent script execution and query manipulation | Jinja autoescape, CSP, parameterized SQL, input bounds |
| Signing/encryption material and provider credentials | Prevent source disclosure and misuse | Environment/ignored `.env`; production startup validation; TLS SMTP; derived code-HMAC subkey |
| Availability and integrity of app data | Bound work and prevent partial commerce state | Request/input limits; rate limits; transactions; explicit reset; schema definition and upgrade tests |
| Dependency artifacts | Know and verify installed package bytes | Exact versions and hashes; pip-audit in CI; SBOM inventory |

Security objectives are confidentiality of account and order information, integrity of account authority and commerce state, availability against common low-cost abuse, accountability for administrator/security events, and reproducibility of the reviewed software environment.

## 4. Threat model

### Adversaries

1. An unauthenticated remote user who submits malformed values, probes routes, attempts login abuse, or exploits browser behavior.
2. An authenticated customer who attempts horizontal or vertical privilege escalation, coupon abuse, cart manipulation, or checkout races.
3. A user with a stolen password but not the required second factor, or with a stale/replayed session/challenge.
4. A malicious or compromised client who forges forms, cookies, IDs, prices, OAuth callbacks, and WebAuthn responses.
5. A developer or operator who accidentally commits a credential, runs a destructive reset, enables debug, or installs an unreviewed package.
6. A malicious package publisher or vulnerable transitive dependency. Hash locks detect byte changes relative to the reviewed lock, while audit checks known advisories; neither proves package code is benign.

### Attacker goals

Read another user's account/order, become an administrator, take over an account, bypass MFA, steal/reset credentials, execute script or SQL, fetch internal resources, manipulate price/stock/discount/credit, repeat a single-use promotion, race orders, erase evidence, or exploit a risky deployment/dependency configuration.

### Assumptions

The host OS, Python runtime, file permissions, and production TLS termination are trusted. Production secrets are injected through a secret manager or environment outside the repository. Administrators have legitimate authority but may make mistakes. SQLite is appropriate for the course/local workload and its transaction behavior is available. The course reviewer can inspect source and run the isolated tests. These are assumptions, not results of an external audit.

## 5. Attack surface and mitigations

### Identity and sessions

Passwords are checked against a minimum/maximum length, common values, personal strings, and (when reachable) the HIBP range service using a five-character hash prefix. Per-email and per-IP throttles reduce online guessing. Unknown accounts take a dummy password-hash path, while registration/reset use decoy or uniform outcomes to reduce account enumeration.

A correct password creates a pending MFA challenge, not an authenticated session. The browser carries an opaque challenge token whose hash, purpose, provider, and expiry are persisted server-side. Email codes expire, are rate-limited and one-use; passkeys use WebAuthn challenge verification; Google sign-in is bound with state, nonce, PKCE, token signature, issuer, audience, and expiry checks, and still flows through local MFA. Recovery codes are one-use hashed values. Password reset requires both a code delivered to the existing email and a recovery code, revokes existing sessions, and does not directly sign in the requester.

Authenticated session cookies contain opaque random values. The database stores token hashes and supports revocation, user-agent binding, idle/absolute expiry, and rotation with a short grace period. Network changes are logged and distant-prefix jumps may be alerted or revoked. The heuristic does not establish geographic distance; VPNs can trigger it and same-prefix travel can evade it.

### Input, browser and query handling

Database operations use placeholders. Input parsers bound path IDs, quantities, search/category values, email, and coupon strings. Jinja autoescaping and a restrictive CSP reduce XSS risk. State-changing forms and the passkey JSON flow use CSRF tokens, with Origin checks for browser requests. Generic error responses avoid returning stack traces. The protected app has no user-controlled shell command, filesystem path, deserialization input, or outbound URL.

### Commerce and authorization

Order retrieval includes both the order ID and the authenticated owner ID; admin routes require an active admin. Cart values represent requested quantities only. Current product prices and active/stock state are re-read from the database. Checkout acquires a write transaction before rebuilding totals and conditionally updating stock and credit. Coupon global uses decrement in the transaction; a unique user/coupon redemption prevents replay. Failed operations roll back together.

### Administration and evidence

Administrative mutations write actor, target, timestamp, IP, and before/after details. Database triggers reject update/delete on audit rows. Security events expose login and checkout anomalies to administrators. These logs support investigation but are not an external tamper-proof log: a host/database administrator could alter the SQLite file itself.

## 6. M4 supply-chain and configuration controls

The runtime and development dependency files are generated from human-maintained `.in` inputs with exact versions and SHA-256 hashes. Deployment/CI installation uses `pip install --require-hashes`. `scripts/check_dependencies.py` fails when a package line is not exact-pinned and hashed. CI runs `pip-audit --strict`. A generated SBOM/dependency inventory is kept under `docs/sbom/`; regenerate it after changing locks and attach the tool/version and output date.

The CI workflow grants read-only repository permission, runs on pushes and pull requests, checks the dependency lock syntax, scans source for common high-confidence credential patterns, verifies the SPDX inventory, installs the locked development environment, audits installed packages, and checks patch whitespace. The two GitHub Actions are pinned to full commit SHAs instead of floating major tags. On 22 Nov 2026, a clean local environment installed `requirements-dev.txt` with `--require-hashes`; `pip-audit --strict` initially identified the base environment's setuptools 65.5.0, so setuptools 84.1.0 was pinned into the dev lock. A subsequent strict audit reported no known vulnerabilities. Hosted CI execution remains pending. The secret scanner is heuristic: it excludes known demo/test evidence, cannot reliably identify all credential formats, does not inspect repository history, and may need a human review for findings.

The repository has no CORS middleware/package. The passkey API is same-origin and the app CSP limits `connect-src` to self. If cross-origin functionality becomes necessary, define explicit allowed origins, credentials policy, methods and headers; never add wildcard credentialed CORS. Flask serves its explicit static directory, not an arbitrary directory endpoint; route review found no user-controlled file-serving endpoint. Production startup requires HTTPS-related settings, a stable strong secret, SMTP, CSRF, and non-debug settings. A fresh production database gets the schema without demo users; explicit reset/reseed is rejected when `APP_ENV=production`. Operations must provision production identities through a separately controlled procedure.

### Safe update procedure

1. Review a proposed dependency change in the `.in` input and confirm ownership/purpose.
2. Regenerate lock files using the documented compiler command in a clean, supported Python environment.
3. Inspect the version and hash diff; do not hand-edit hashes or trust a lock update from an unreviewed source.
4. Run CI, `pip-audit`, the project test suites, and the focused change tests. Review advisories and any accepted exception with a dated rationale.
5. Generate the SBOM inventory from the same locked environment and attach it to the release/review.
6. Back up application data before deployment. Apply only reviewed schema upgrades. Do not run `init-db` or `--rb` in production; those commands delete data and seed demo accounts. Rollback should restore the tested application version and verified backup.
7. Rotate exposed secrets and revoke/replace credentials at the issuing provider; removing a secret from the latest tree does not remove it from Git history.

## 7. Session-state write review

All protected-app `session` mutations were enumerated in identity, cart, commerce, and CSRF modules. They have distinct sensitivity:

| State | Writes/clears | Trust/validation rule |
|---|---|---|
| `pending_challenge`, `mfa_switch_challenge` | `identity/challenges.py` create/current/take/clear | Browser token is opaque; server stores only token hash and purpose/user/expiry. Missing, expired, or consumed server row fails closed. |
| `google_oauth` | `identity/google_login.py` start/callback | Single-use state/nonce/PKCE verifier with timestamp; removed on callback; provider token is verified before account use. |
| `reset` | `identity/reset.py` | Temporary email/recovery progress with expiry and attempt bounds; reset rechecks server data and clears state on completion/failure. |
| `decoy` | `identity/auth.py`, `identity/mfa.py` | Enumeration-resistance state only; uses visitor-provided masked address; never grants authentication. |
| `csrf` | `identity/csrf.py` | Random synchronizer token; rotated at authentication boundary; compared in constant time and coupled with Origin checks. |
| `cart` | `cart/cart.py`, `commerce/orders.py` | Untrusted convenience data; IDs/qty bounded and product active/stock/price reloaded from DB; cleared after checkout. |
| `coupon` | `cart/cart.py`, `commerce/orders.py` | Untrusted code hint; revalidated against active status, global uses and user's redemption in checkout transaction; cleared if invalid or consumed. |
| `session.modified` | cart mutation paths | Ensures nested cart updates are serialized; it grants no authority. |
| `session.clear()` | `identity/auth.py` logout | Removes browser workflow state; server session is separately revoked before clearing. |

The secure session module deliberately does not store `user_id`, role, price, credit, or order authority in Flask's client-side session. Flask's signed cookie protects integrity but is not treated as secret storage. Review future session writes against this rule.

## 8. Residual risks and recommendations

- **Demo accounts:** credentials are intentionally public for local coursework. Production reset/seed is blocked; deployment must create a non-demo admin through a separately reviewed provisioning procedure. Never reuse demo credentials.
- **SQLite file boundary:** SQLite constraints and triggers protect application-level operations, not a host administrator who can directly replace the file. Production host access, backups, encryption-at-rest requirements, and log retention need deployment-specific policy.
- **CSRF test defaults:** most legacy test helpers turn CSRF off for convenience. Production refuses this setting and focused tests exercise the guard, but future suites should make security-relevant settings explicit.
- **External service behavior:** OAuth, HIBP, and SMTP rely on provider availability and correct deployment DNS/TLS. Offline HIBP checks fail open with a log warning; that availability choice is documented.
- **Network-based travel heuristic:** prefix comparison is approximate, not geolocation, and default action is alert.
- **Secret scanner:** current CI scanner catches selected credential patterns in working-tree text; add a dedicated scanner/history scan before public release, and rotate any real credential discovered.
- **Dependency audit:** a clean `pip-audit` run is time-bound to the current advisory database. Re-run before release and after each lock update.
- **Red Team coverage:** the local naive twin demonstrates selected attack classes, but it is not a substitute for the required six-person, time-boxed adversarial exercise on an isolated target.
- **Production hosting:** app is started with Flask's development server for local use. A production deployment must use a production WSGI server behind a correctly configured TLS proxy and must set `BEHIND_PROXY` only when exactly one trusted hop is present.

## 9. Verification and evidence map

The repository contains focused suites for smoke behavior, SQLi/XSS, input bounds, sessions and schema upgrades, MFA/passkeys/Google, mail, checkout transactions, coupon races, IDOR/workflow, audit, checkout throttling, and fault injection. `docs/security_coverage_matrix.md` links threats to their corresponding code and evidence. `evidence/m2/` and `evidence/m3/` contain local transcripts/screenshots. The existing README records selected historical assertion totals; those numbers should be refreshed by the team after a current full run and should not be treated as this report's fresh test result.

No claim is made here that CI has already run on a remote forge, that current advisories are absent, that a live production server was scanned, or that a Red Team window occurred. Those are separate evidence items.

## 10. Conclusion

SecureShop's design makes important authority decisions on the server, verifies identity through staged factors, and constrains commerce changes with database-backed authorization and transactions. Test and transcript artifacts give reviewers concrete ways to inspect those decisions. M4 makes dependency bytes, production reset behavior, configuration assumptions, session state, and report evidence more explicit. The remaining work is operational: run the locks and audit in CI, refresh the SBOM and reports against the final repository state, complete the real team exercise, and verify the intended production deployment profile.
