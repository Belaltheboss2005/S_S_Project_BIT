# M1 evidence

## Folder contents

- [`m1_test_run.txt`](m1_test_run.txt) — saved M1 hardening run: **109 passed, 0 failed**.
- [`screenshots/`](screenshots/) — six naive/defended pairs rendered by Edge from the apps’ real HTML responses.
- [`transcripts/`](transcripts/) — corresponding requests, redirects, status codes, response excerpts, and relevant headers. CSRF and session tokens are redacted.
- [`capture.py`](capture.py) — reproducible capture runner. It uses temporary databases and shuts down the local servers when finished.

Run from the repository root:

```powershell
venv\Scripts\python.exe evidence\m1\capture.py
```

The runner starts the naive app on port 5101, the defended development app on port 5100, and its HTTPS profile on port 5102. Microsoft Edge must be installed at the path configured near the top of `capture.py`.

## Checklist evidence

| README §7.2 item | Live naive screenshot | Live defended screenshot | Test or source evidence |
|---|---|---|---|
| CSRF | [naive](screenshots/03_csrf_naive_accepts_secure_rejects_naive.png) | [defended](screenshots/03_csrf_naive_accepts_secure_rejects_defended.png) | [request transcript](transcripts/03_csrf_naive_accepts_secure_rejects.txt); `PASS CSRF:` lines in the test run cover wrong/foreign tokens, cross-origin requests, token rotation, templates, and API |
| Login and registration throttling | [naive](screenshots/04_login_throttling_naive.png) | [defended](screenshots/04_login_throttling_defended.png) | [request transcript](transcripts/04_login_throttling.txt); `PASS throttle:` lines cover per-email/IP lockout, expiry, and registration caps |
| Password policy | [naive](screenshots/05_password_policy_naive.png) | [defended](screenshots/05_password_policy_defended.png) | [request transcript](transcripts/05_password_policy.txt); `PASS policy:` and `PASS HIBP:` lines cover length, common/personal/breached checks, and fail-open behavior |
| Account enumeration | [naive](screenshots/06_account_enumeration_naive.png) | [defended](screenshots/06_account_enumeration_defended.png) | [request transcript](transcripts/06_account_enumeration.txt); `PASS enumeration:` lines cover registration/reset flows, dummy hash, and timing |
| Recovery and reset | [naive](screenshots/07_recovery_reset_naive.png) | [defended](screenshots/07_recovery_reset_defended.png) | [request transcript](transcripts/07_recovery_reset.txt); `PASS recovery:` and `PASS reset:` lines cover one-use hashed codes, two proofs, revocation, and MFA |
| HTTPS deployment | [naive](screenshots/08_https_deployment_naive.png) | [defended](screenshots/08_https_deployment_defended.png) | [request transcript](transcripts/08_https_deployment.txt); `PASS production check:` and `PASS HTTPS:` lines cover unsafe startup refusal, HSTS, and the Secure `__Host-` cookie |
| Impossible travel | No corresponding naive session/travel route | No meaningful browser attack page | `PASS travel:` lines cover IP changes, distant-jump alerts, and optional session revocation |
| Randomness, key handling, and crypto review | No matching request-level demo | No meaningful browser attack page | [`M1 security notes`](../../docs/M1_security_notes.md) §§2–4 inventory crypto calls and keys; the test run checks recovery hashes and HIBP prefix disclosure. The naive hard-coded secret and plaintext passwords are documented in [`naive/README.md`](../../naive/README.md). |
| Confirmation-link expiry (N/A) | N/A: no confirmation link exists | N/A: no confirmation link exists | [`M1 security notes`](../../docs/M1_security_notes.md) §5 and the test run document the 10-minute, single-use email-code expiry |

Each PNG contains the app’s actual rendered response with the request/status banner used by M2. The response page and app styles are retained. Items without a corresponding user-facing naive flow are supported by the saved checks or source review instead of a fabricated attack screenshot.
