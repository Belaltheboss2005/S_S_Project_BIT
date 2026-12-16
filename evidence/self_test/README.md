# SecureShop self-test evidence

Run date: 2026-12-16 17:54:01 +0200

Runtime:
- Python 3.9.6
- Repository HEAD: `9e4f761907d42b4339da472e76aae4655b150dcf`
- Working tree included the production-safe M1 test-harness fix documented below.

The full evidence log is [`self_test.log`](self_test.log). It contains the exact
command output for the suites listed here.

| Suite | Result |
|---|---:|
| `tests/smoke_test.py` | 44 passed |
| `tests/test_checkout_transaction.py` | 1 passed |
| `tests/test_m3_access_workflow.py` | 27 passed |
| `tests/test_m3_coupons_races.py` | 18 passed |
| `tests/test_m3_admin_audit.py` | 7 passed |
| `tests/test_m3_checkout_rate_limit.py` | 8 passed |
| `tests/test_m3_fault_injection.py` | 6 passed |
| `tests/test_sessions.py` | 50 passed |
| `tests/test_m1_hardening.py` | 108 passed |
| `tests/test_mfa.py` | 61 passed |
| `tests/test_passkeys.py` | 37 passed |
| `tests/test_google.py` | 51 passed |
| `tests/test_injection_xss.py` | 45 passed |
| `tests/test_mailer.py` | 30 passed |
| `tests/test_m2_input_validation.py` | 51 passed |

No suite reported a failure in the recorded run. The run does not replace the
separate Red/Blue exercise or the remaining screenshots for live/browser cases.

## M1 test-harness correction

The first run exposed a test setup defect: the M1 suite created a
`APP_ENV=production` app through `make_app()`, whose default initialization tried
to seed demo accounts. Production correctly rejects demo seeding, so the test
ended with `RuntimeError` after many checks passed.

The fix makes `tests/helpers.py` seed demo data only for development test apps.
The production test now initializes an empty disposable schema and provisions a
synthetic account directly in the temporary database. It still verifies
production startup rejection, safe HTTPS/HSTS/cookie behavior, CSRF behavior,
and the protected login flow.
