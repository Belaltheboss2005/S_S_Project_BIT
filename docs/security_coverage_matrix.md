# Security Coverage Matrix

This matrix maps the current course topic set to its defence, code, and saved validation. “Implemented” means the application has a defence; it does not mean every Red Team exercise or report deliverable is complete. M3/M4 topics without a code defence remain open and are not represented as passing naive-vs-defended evidence.

| ID | Topic | Current defence / status | Code or notes | Evidence |
|---|---|---|---|---|
| C01 | SQL injection | Implemented: parameterized queries and escaped LIKE patterns | `db.py`, feature modules | `tests/test_injection_xss.py`; `docs/M2_security_notes.md` |
| C02 | Reflected and stored XSS | Implemented: template escaping and CSP | `app.py`, `templates/` | `tests/test_injection_xss.py`; manual Chromium note in README §10 |
| C03 | Session hijack / cookie theft | Implemented: opaque DB token, UA binding, secure cookie attributes | `identity/sessions.py` | `tests/test_sessions.py` |
| C04 | Replay, stale token, fixation | Implemented: rotation, expiry and revocation | `identity/sessions.py` | `tests/test_sessions.py` |
| C05 | Credential stuffing / stolen password | Implemented: MFA after local password | `identity/auth.py`, `identity/mfa.py` | `tests/test_mfa.py` |
| C06 | Email-code brute force | Implemented: bounded attempts, cooldown, expiry, one-time HMAC | `identity/mfa.py` | `tests/test_mfa.py` |
| C07 | MFA enrolment takeover | Implemented: verified first enrolment and no overwrite | `identity/mfa.py` | `tests/test_mfa.py` §§10–11 |
| C08 | Passkey phishing / replay | Implemented: origin/RP binding, verification, replay checks | `identity/passkeys.py` | `tests/test_passkeys.py` |
| C09 | OAuth attacks | Implemented: state, nonce, PKCE, fixed redirect and token validation | `identity/google_login.py` | `tests/test_google.py` |
| C10 | Google account pre-hijack | Implemented: unconfirmed squat credentials discarded | `identity/google_login.py` | `tests/test_google.py` §6 |
| C11 | Broken access control / IDOR | Partial: ownership checks exist; full every-route M3 sweep outstanding | `identity/auth.py`, `commerce/orders.py`, `administration/admin.py` | `tests/smoke_test.py`; M3 route sweep open |
| C12 | Price / quantity tampering | Implemented: DB prices, bounded quantity, transactional recheck | `cart/cart.py`, `commerce/orders.py` | `evidence/m2/README.md`; `tests/test_m2_input_validation.py` |
| C13 | Weak credential storage | Implemented: salted scrypt / PBKDF2 fallback | `identity/password_hash.py` | `tests/smoke_test.py`, `tests/test_m1_hardening.py` |
| C14 | Hard-coded secrets | Partial: runtime secret configuration; full secret scan outstanding | `config.py`, `.env.example` | `tests/test_mailer.py`; M4 scan open |
| C15 | Error information leakage | Implemented: generic errors and safe debug setting | `app.py` | `tests/smoke_test.py` |
| C16 | Audit trail | Partial: auth/security events only; admin-action attribution/alerts outstanding | `identity/sessions.py` | `tests/test_sessions.py`, `tests/test_mfa.py` |
| C17 | Mail credential theft / downgrade | Implemented: verified TLS before AUTH | `services/mailer.py` | `tests/test_mailer.py` (mock TLS; real App Password check outstanding) |
| C18 | Email address squatting | Implemented: unconfirmed account credentials/codes discarded | `identity/auth.py` | `tests/test_mfa.py` §13 |
| C19 | Mail outage | Implemented: cleanup and friendly failure | `identity/mfa.py`, `services/mailer.py` | `tests/test_mfa.py`, `tests/test_mailer.py` |
| C20 | CSRF | Implemented: synchronizer token and Origin validation | `identity/csrf.py`, forms, passkey JS | `evidence/m1/screenshots/03_csrf_naive_accepts_secure_rejects_defended.png`; `evidence/m1/transcripts/03_csrf_naive_accepts_secure_rejects.txt`; `evidence/m1/m1_test_run.txt` |
| C21 | Password guessing / spraying | Implemented: email and IP limits, registration cap | `identity/throttle.py` | `evidence/m1/screenshots/04_login_throttling_defended.png`; `evidence/m1/transcripts/04_login_throttling.txt`; `evidence/m1/m1_test_run.txt` |
| C22 | Weak / breached password | Implemented: length, common/personal and HIBP checks | `identity/passwords.py` | `evidence/m1/screenshots/05_password_policy_defended.png`; `evidence/m1/transcripts/05_password_policy.txt`; `evidence/m1/m1_test_run.txt` |
| C23 | Account enumeration | Implemented: decoy registration, dummy hash, uniform reset response | `identity/auth.py`, `identity/mfa.py`, `identity/reset.py` | `evidence/m1/screenshots/06_account_enumeration_defended.png`; `evidence/m1/transcripts/06_account_enumeration.txt`; `evidence/m1/m1_test_run.txt` |
| C24 | Lost factor / reset social engineering | Implemented: one-use recovery code and two-proof reset; verified helpdesk procedure is operational policy | `identity/recovery.py`, `identity/reset.py` | `evidence/m1/screenshots/07_recovery_reset_defended.png`; `evidence/m1/transcripts/07_recovery_reset.txt`; `evidence/m1/m1_test_run.txt`; helpdesk policy/report still needed |
| C25 | Impossible travel | Implemented heuristic: IP-prefix jump alert, optional revoke | `identity/sessions.py` | `evidence/m1/m1_test_run.txt`; no naive session/travel route exists |
| C26 | Insecure deployment | Implemented: production validation, HSTS, secure host cookie | `config.py`, `app.py` | `evidence/m1/screenshots/08_https_deployment_defended.png`; `evidence/m1/transcripts/08_https_deployment.txt`; `evidence/m1/m1_test_run.txt` |
| C27 | Integer overflow | Implemented: bounded integer converter | `converters.py` | `evidence/m2/README.md` |
| C28 | Input bounds / truncation | Implemented: explicit length and quantity bounds | `cart/cart.py`, `catalog/catalog.py`, `identity/auth.py` | `tests/test_m2_input_validation.py`; `evidence/m2/README.md` |
| C29 | Command injection / path traversal / SSRF / deserialization | N/A by construction, verified by static scans and requests | `docs/M2_security_notes.md` | `evidence/m2/README.md`; `tests/test_m2_input_validation.py` |
| C30 | Buffer overflow / off-by-one | N/A for pure Python memory safety; boundary cases tested | `docs/M2_security_notes.md` | `tests/test_m2_input_validation.py` |
| C31 | Log4Shell | N/A: no Java/Log4j dependency | `docs/M2_security_notes.md` | dependency/source review; no live demo applicable |
| C32 | Coupon abuse (limits, stacking, replay) | Open: per-user limits and replay hardening not complete | `cart/`, `commerce/`; naive stacking route | `naive/README.md`; M3 implementation and capture outstanding |
| C33 | Checkout race / double spend | Partial: transaction uses `BEGIN IMMEDIATE`; concurrency validation outstanding | `commerce/orders.py` | M3 concurrent test/evidence outstanding |
| C34 | Workflow bypass / step skipping | Partial: pending MFA gate exists; checkout/admin workflow sweep outstanding | `identity/mfa.py`, `commerce/`, `administration/` | `tests/test_mfa.py`; full M3 sweep outstanding |
| C35 | Admin security log / alert thresholds | Open | `administration/` | M3 implementation/evidence outstanding |
| C36 | Admin repudiation / action logging | Open: auth audit exists, admin mutation audit incomplete | `administration/`, `identity/sessions.py` | M3 implementation/evidence outstanding |
| C37 | Verified helpdesk recovery | Open as an operational policy | `docs/M1_security_notes.md` | Policy and exercise evidence outstanding |
| C38 | Checkout/mail fault injection | Partial mail failure coverage; checkout DB fault injection outstanding | `commerce/orders.py`, `services/mailer.py` | `tests/test_mailer.py`; M3 DB fault evidence outstanding |
| C39 | Bot / behavioural anomaly | Bonus, open | login/checkout | M3 optional implementation/evidence outstanding |
| C40 | Dependency integrity / SBOM | Open: hash pinning, audit and SBOM pending | `requirements*.txt` | M4 evidence outstanding |
| C41 | CI dependency / secret scan | Open | CI configuration | M4 evidence outstanding |
| C42 | Security misconfiguration | Partial: production profile exists; demo credential, static exposure and full review pending | `config.py`, `app.py` | M1 transcript; M4 review outstanding |
| C43 | Software/data integrity and session writes | Open review/documentation task | app/session code | M4 review/evidence outstanding |

## Demo evidence status

- M1 defended checks and per-item evidence index: [`evidence/m1/README.md`](../evidence/m1/README.md), transcript [`evidence/m1/m1_test_run.txt`](../evidence/m1/m1_test_run.txt).
- M2 request/response transcripts and screenshots: [`evidence/m2/README.md`](../evidence/m2/README.md).
- M3/M4 rows marked open or partial above need implementation or focused capture before they can be checked off. Do not treat this matrix as a substitute for the course reports or the six-person team exercise.
