# Security Coverage Matrix — SecureShop

**Scope:** secure Flask/SQLite application, its separate local-only naive twin, and course evidence present in this repository. “Defended” means a control or test exists; it does not imply an external penetration test. M4-only reports and Red/Blue exercise remain draft/pending where people or live observations are required.

| ID | Threat / attack scenario | Root cause | Defence / disposition | Location | Evidence / status |
|---|---|---|---|---|---|
| M1-01 | CSRF against state changes and passkey API | Browser sends ambient cookies cross-origin | Per-session synchronizer token and Origin checks; production requires CSRF | `identity/csrf.py`, templates, `identity/passkeys.py` | `tests/test_m1_hardening.py`; M1 notes §1; naive demo still required |
| M1-02 | Password guessing, stuffing, spraying | Unlimited credentials attempts | Per-email and per-IP throttles, temporary locks | `identity/throttle.py`, `identity/auth.py` | `tests/test_m1_hardening.py` |
| M1-03 | Weak or breached password | Weak-only length checks | 12–128 chars, common/personal checks, HIBP k-anonymity | `identity/passwords.py` | `tests/test_m1_hardening.py` |
| M1-04 | Account enumeration | Different responses/timing for known users | Decoy registration, dummy hash, uniform reset response | `identity/auth.py`, `identity/mfa.py`, `identity/reset.py` | `tests/test_m1_hardening.py`, `tests/test_mfa.py` |
| M1-05 | Lost passkey / social-engineering recovery | No backup factor or unsafe support override | One-time recovery codes; reset requires email code and recovery code; help desk cannot bypass | `identity/recovery.py`, `identity/reset.py`, `docs/M3_helpdesk_policy.md` | `tests/test_m1_hardening.py`; M3 evidence |
| M1-06 | Session theft, fixation, replay, stale session | Long-lived bearer session | Opaque random DB-backed tokens, UA binding, rotation, idle/absolute expiry, revocation | `identity/sessions.py` | `tests/test_sessions.py`; naive/defended M3 workflow transcripts |
| M1-07 | Impossible-travel session reuse | Session use changes network unnoticed | Network-change audit and alert; optional revoke mode | `identity/sessions.py` | `tests/test_m1_hardening.py`; physical-location testing not performed |
| M1-08 | Unsafe production configuration | Dev defaults exposed in deployment | Startup validation, secure cookie/HSTS, https WebAuthn origin, SMTP, CSRF; debug off | `config.py`, `app.py` | `tests/test_m1_hardening.py`; see configuration review |
| M1-09 | Cryptographic key reuse / weak randomness | Predictable tokens or master key reuse | `secrets`, salted password hashes, derived email-code HMAC key, constant-time comparison | `identity/*`, `config.py` | `docs/M1_security_notes.md` §2–4; test suites |
| M1-10 | OAuth login CSRF / token substitution | Unbound OAuth callback | Random state, nonce, PKCE, issuer/audience/signature/expiry checks, local MFA | `identity/google_login.py` | `tests/test_google.py` |
| M1-11 | Passkey phishing/replay/clone | Unbound or reusable WebAuthn challenge | RP ID/origin/user verification checks and one-use server-side challenges | `identity/passkeys.py`, `identity/challenges.py` | `tests/test_passkeys.py` |
| M1-12 | Email code brute force/reuse | Short code without bounds | 10-minute expiry, five guesses, cooldown, HMAC storage, one-use consumption | `identity/mfa.py`, `identity/challenges.py` | `tests/test_mfa.py`, `tests/test_mailer.py` |
| M2-01 | SQL injection | SQL assembled from untrusted values | Parameterized statements; constant SQL fragments | feature modules, `db.py` | `tests/test_injection_xss.py` |
| M2-02 | Reflected/stored XSS | Unescaped user content / inline execution | Jinja autoescape and restrictive CSP | templates, `app.py` | `tests/test_injection_xss.py`; M3 screenshots/transcripts |
| M2-03 | Command injection | User input passed to shell | No shell/process execution path in secure app | application source | AST checks in `tests/test_m2_input_validation.py`; naive demo M2 evidence |
| M2-04 | Path traversal | Request controls file path | No user-controlled file-serving route; static safe path handling | app routing | AST checks and `evidence/m2/` |
| M2-05 | SSRF | User controls server-side destination | Outbound HTTP targets are fixed provider endpoints; SMTP is deployment config | `identity/google_login.py`, `identity/passwords.py`, `services/mailer.py` | AST checks and `evidence/m2/`; fixed-host review |
| M2-06 | Insecure deserialization | Untrusted serialized object input | No pickle/YAML-like deserializer; Flask signed JSON session | `app.py` and application source | Static scan in `tests/test_m2_input_validation.py` |
| M2-07 | Oversized IDs, quantities, search strings, email | Unbounded or coercive input | Bounded IDs, ASCII quantity whitelist, length checks and escaped LIKE | `converters.py`, feature modules | `tests/test_m2_input_validation.py` |
| M2-08 | Client-supplied price or inventory | Trusting hidden fields/client state | Prices/stock re-read from DB; transactional checkout | `cart/cart.py`, `commerce/orders.py` | `tests/test_checkout_transaction.py`, `evidence/m2/` |
| M3-01 | IDOR on orders/admin objects | Object IDs treated as authority | Owner-scoped order queries; admin role gate; uniform 404 for foreign object | `commerce/orders.py`, `administration/admin.py` | `tests/test_m3_access_workflow.py`, `evidence/m3/` |
| M3-02 | Coupon reuse, guessing, stacking | Client-controlled or repeatable discounts | Atomic use counts, per-account uniqueness, one coupon, invalid-attempt throttle | `cart/cart.py`, `commerce/orders.py`, schema | `tests/test_m3_coupons_races.py`, transcripts |
| M3-03 | Checkout race / partial transaction | Concurrent updates and exception halfway | `BEGIN IMMEDIATE`, conditional stock/credit updates, rollback | `commerce/orders.py` | `tests/test_m3_coupons_races.py`, `tests/test_m3_fault_injection.py` |
| M3-04 | Workflow bypass / pending MFA | Password step mistaken for authenticated state | DB-backed short-lived opaque challenges; protected routes require completed MFA | `identity/challenges.py`, `identity/auth.py`, `identity/mfa.py` | `tests/test_mfa.py`, `tests/test_m3_access_workflow.py`, transcripts |
| M3-05 | Admin repudiation / audit tampering | Privileged action has no immutable record | Before/after audit records; SQLite update/delete triggers | `administration/admin.py`, `schema.sql` | `tests/test_m3_admin_audit.py` |
| M3-06 | Login/checkout anomaly bursts | Repeated actions overwhelm service or business process | Atomic account/IP windows, security events and admin alerts | `identity/throttle.py`, `commerce/orders.py` | `tests/test_m3_checkout_rate_limit.py` |
| M3-07 | Exceptional DB/mail failure | Partial state or dead-end MFA flow | Checkout rollback; mail failure removes unusable challenge and permits retry | `commerce/orders.py`, `identity/mfa.py` | `tests/test_m3_fault_injection.py` |
| M4-01 | Dependency substitution / unreviewed upgrade | Floating dependency ranges | Hash-locked runtime/dev requirements, CI pin check and pip-audit | `requirements*.txt`, `.github/workflows/security.yml` | Local hash-enforced install and `pip-audit --strict` passed 22 Nov 2026; hosted CI pending |
| M4-02 | Accidental committed credential | Secrets placed in source/history | CI heuristic source scanner; `.env` ignored; runtime config from environment | `scripts/secret_scan.py`, `.gitignore`, `config.py` | Scanner configured; history scan not included |
| M4-03 | Demo credentials used in production | Public seed passwords are known | Production startup creates schema without demo users; explicit reset/seed is rejected; production operations must provision accounts separately | `db.py`, `config.py` | Code review; no production instance tested |
| M4-04 | CORS exposure | Over-broad cross-origin policy | No CORS middleware/package; same-origin CSP/API policy; do not add wildcard CORS | `app.py`, `identity/passkeys.py` | Source review; no browser-origin scan captured |
| M4-05 | Static/directory disclosure | Server exposes source or arbitrary filesystem | Only Flask static tree is served; no directory listing or user-controlled file route | `app.py`, templates and routes | Source review; no deployed-server scan captured |
| M4-06 | Debug console / verbose errors | Debugger gives code execution or leaks internals | `debug=False`, generic error pages, production rejects DEBUG | `app.py`, `config.py` | `tests/test_m1_hardening.py`; startup review |
| M4-07 | Update/data integrity failure | Unverified lock changes or destructive migration | Hash verification; canonical schema; additive transactional upgrades; reset is explicit and production-blocked | requirements, `db.py`, `schema.sql` | `tests/test_sessions.py`; deployment procedure below |
| M4-08 | Session state tampering / stale authorization | Sensitive workflow state kept client-side | Auth session is DB-backed; cookie holds opaque token; MFA/OAuth/reset state is short-lived and purpose-bound; cart/coupon are untrusted convenience state revalidated against DB | `identity/sessions.py`, `identity/challenges.py`, `identity/google_login.py`, `identity/reset.py`, `cart/cart.py`, `commerce/orders.py` | Session-write review in `docs/M4_security_design_report.md` §7 |

## Evidence boundary

The existing M1–M3 suites and local evidence are repository artifacts, not a claim that every row has a separate browser screenshot or that an external target was tested. The full course Red/Blue exercise needs named participants, a scheduled window, and original findings; `docs/M4_red_team_report.md` is a fill-in report and is not marked complete until that happens. M1 evidence gaps and live mail/deployment checks remain visible in the reports.

The consolidated 2026-12-16 self-test rerun is recorded in
`evidence/self_test/self_test.log`. The rerun covered 15 suites and all suites
passed. It is local test-client evidence, not a replacement for the fixed-window
Red/Blue exercise.

The bounded loopback Red/Blue-style pass on 2026-12-16 is recorded in
`evidence/red_blue/`. It found no vulnerability in the tested CSRF, login-burst,
search/XSS, oversized-ID, protected-route, and `.env` exposure checks.
