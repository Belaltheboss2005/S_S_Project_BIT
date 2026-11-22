# M3 Security Coverage Matrix

Scope: defenses are exercised with isolated SQLite databases and Flask's test client. The
separate `evidence/m3/capture.py` runner intentionally exercises only the local vulnerable twin
and an isolated protected app; it starts no HTTP server and sends no request outside the process.

## ID-bearing route inventory

| Route | ID scope | Expected boundary |
|---|---|---|
| `GET /product/<product_id>` | Public catalogue product | Public by design; missing/inactive products are 404 |
| `POST /cart/add/<product_id>` | Current browser cart | May add an active product to this session only |
| `POST /cart/update/<product_id>` | Current browser cart | May update only this session's existing item |
| `POST /cart/remove/<product_id>` | Current browser cart | Removes only this session's item |
| `GET /orders/<order_id>` | Order owner | Query includes both order ID and authenticated `user_id`; other users receive 404 |
| `POST /admin/users/<user_id>` | Administrator | `admin_required`; self role/status change blocked; missing user is 404 |
| `GET/POST /admin/products/<product_id>/edit` | Administrator | `admin_required`; missing product is 404 |
| `POST /admin/products/<product_id>/toggle` | Administrator | `admin_required`; missing product is 404 |
| `POST /admin/coupons/<coupon_id>/toggle` | Administrator | `admin_required`; missing coupon is 404 |

Identity and MFA routes resolve user IDs from database-backed, short-lived challenges referenced
by opaque browser tokens, not from form/path IDs or browser-supplied workflow state.
The route coverage assertions are in `tests/test_m3_access_workflow.py`.

| Area | Route / request exercised | Expected protected result | Automated evidence |
|---|---|---|---|
| Horizontal IDOR | User A creates an order; user B requests `GET /orders/<A-order-id>` | 404; the owner gets 200 | `tests/test_m3_access_workflow.py`, `evidence/m3/01_idor_naive.txt`, `02_idor_defended.txt` |
| Missing object IDs | Admin submits POST to user/product/coupon ID routes with unknown IDs | 404; no success-shaped response | `tests/test_m3_access_workflow.py` |
| Vertical access | Ordinary user sends GET and POST to admin routes, including ID-bearing mutations and `/admin/security-log` | 403; attempt is recorded | `tests/test_m3_access_workflow.py`, `evidence/m3/18_admin_access_naive.txt`, `19_admin_access_defended.txt` |
| Public and session-scoped IDs | Product detail and cart add/update/remove IDs | Product detail remains public; cart changes only the caller's session and never inventory | `tests/test_m3_access_workflow.py` |
| MFA workflow | Password-only client requests account, checkout, orders, confirmation and admin pages; tries to restart setup; deletes its pending challenge row | Protected pages redirect; setup override is 403; missing server state cannot advance the flow | `tests/test_m3_access_workflow.py`, `tests/test_mfa.py`, `evidence/m3/16_mfa_workflow_naive.txt`, `17_mfa_workflow_defended.txt` |
| WebAuthn workflow replay | Submit a stale or repeated passkey assertion | Challenge is held server-side, bound to the MFA challenge and consumed once | `tests/test_passkeys.py` |
| Checkout confirmation workflow | Authenticated user requests an order ID that was never created | 404 | `tests/test_m3_access_workflow.py` |
| Coupon reuse | Redeem `WELCOME10`, then attempt to apply it again as the same user; use a one-global-use coupon twice | One redemption per account; global `uses_left` is also consumed atomically | `tests/test_m3_coupons_races.py`, `evidence/m3/14_coupon_reuse_naive.txt`, `15_coupon_reuse_defended.txt` |
| Coupon switching / stacking | Alternate `HALF` and `FORTY` six times, then apply a 90% coupon | One coupon code is retained; discounts replace, never stack; total remains at least 10% of subtotal | `tests/test_m3_coupons_races.py`, `evidence/m3/03_coupon_stacking_naive.txt`, `04_coupon_stacking_defended.txt` |
| Coupon guessing | Submit ten invalid coupon codes, then a valid one from the same IP | Further applications are throttled for the 15-minute window and logged | `tests/test_m3_coupons_races.py` |
| Stock race | Ten concurrent checkout requests for one in-stock item | Exactly one order; stock and credit stay nonnegative | `tests/test_m3_coupons_races.py`, `evidence/m3/07_checkout_race_naive.txt`, `08_checkout_race_defended.txt` |
| Credit race | Ten concurrent checkout requests when credit covers one order but stock covers all | Exactly one order; balance is zero, stock remains nonnegative | `tests/test_m3_coupons_races.py` |
| Coupon race | Ten concurrent checkouts contend for one coupon use | Exactly one order consumes the coupon | `tests/test_m3_coupons_races.py` |
| Stale price | Price changes after the initial cart read but before checkout's transaction re-read | Order uses the current DB price | `tests/test_checkout_transaction.py` |
| Google + local MFA | Google callback for a new or linked account, then local factor | No authenticated session until a local factor is enrolled or passes | `tests/test_google.py` |
| Security log | Admin opens `/admin/security-log`, filters by event, and reviews login/checkout anomalies | Auth/security and admin mutations display with actor, time, event, IP, result; >5 failed sign-ins/IP/5m and checkout-burst alerts are highlighted | `tests/test_m3_admin_audit.py`, `tests/test_m3_checkout_rate_limit.py`, `evidence/m3/09_admin_security_log_checkout_alert.txt`, `screenshots/05_admin_security_log_checkout_alert.png` |
| Admin non-repudiation | Admin creates/updates/toggles users, products and coupons | Each successful mutation records actor, action, target, before/after values and IP | `tests/test_m3_admin_audit.py`, `evidence/m3/10_admin_action_naive.txt`, `11_admin_action_defended.txt` |
| Audit immutability | Attempt UPDATE and DELETE on admin audit rows | SQLite triggers reject both operations | `tests/test_m3_admin_audit.py` |
| Checkout rate/timing anomaly | Submit repeated checkouts for one account or from one IP within the configured windows | Atomically permits at most 5/account/10s and 30/IP/60s; logs a `checkout_burst_suspected` event and blocks excess attempts | `tests/test_m3_checkout_rate_limit.py` |
| Fault injection: database | Force `order_items` insertion to fail after stock/credit/coupon updates | Exception is surfaced; the order, inventory, balance, coupon use and redemption all roll back | `tests/test_m3_fault_injection.py` |
| Fault injection: mail | Fail MFA email delivery during login, restore mail and retry | No authenticated session or unusable code is left; retry completes MFA | `tests/test_m3_fault_injection.py`, `evidence/m3/12_login_mfa_naive.txt`, `13_login_mfa_defended.txt` |
| Help-desk recovery | Review no-bypass policy; attempt recovery without an email code or recovery code | Support cannot bypass MFA; self-service reset requires both proofs; no privileged support-reset route exists | `docs/M3_helpdesk_policy.md`, `tests/test_m1_hardening.py` §6, `evidence/m3/10_admin_action_naive.txt` |

## Result

Run these commands from the repository root:

```bash
python3 tests/test_m3_access_workflow.py
python3 tests/test_m3_coupons_races.py
python3 tests/test_m3_admin_audit.py
python3 tests/test_m3_checkout_rate_limit.py
python3 tests/test_m3_fault_injection.py
python3 tests/test_checkout_transaction.py
python3 tests/test_google.py
python3 evidence/m3/capture.py
```

`evidence/m3/` contains local naive-vs-defended request/response transcripts for IDOR, coupon
stacking, unauthenticated checkout and ten concurrent checkout attempts, plus browser screenshots
for IDOR, coupon stacking and the admin checkout-burst alert. The automated test assertions provide
protected-app evidence for authorization, coupon reuse, admin logging, workflow, rollback and mail
recovery. The evidence README distinguishes browser screenshots from test-client transcripts.

## Help-desk identity recovery policy

See [`M3_helpdesk_policy.md`](M3_helpdesk_policy.md). Support staff must never collect passwords,
email codes, passkey assertions or recovery codes, impersonate a user, or bypass MFA. The
application has no privileged help-desk reset route. Self-service reset requires both a code sent
to the existing email address and one unused recovery code; if either is unavailable, the account
stays locked rather than being reset through an unaudited support action.
