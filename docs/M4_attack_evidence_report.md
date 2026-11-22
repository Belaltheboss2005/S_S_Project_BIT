# SecureShop Attack Evidence Report

**Status:** Evidence index and report draft based on checked-in local artifacts. This report does not claim a new external penetration test.  
**Target boundary:** isolated local Flask test clients and the project's own `naive/` app only. No external host was contacted for attack testing.

## 1. Purpose and method

This report organizes attack demonstrations and regression evidence already stored in the repository. The secure application is the system under test. Where a naive/defended pair exists, the naive result shows the deliberately weak behavior and the defended result shows the control. Test-client transcripts are labeled as transcripts; PNG files are labeled as screenshots. Automated assertions support cases where a separate manual capture is not present.

The M2 and M3 evidence runners use local app instances and isolated temporary databases. Their purpose is reproducibility and coursework demonstration, not a statement that a production service was scanned. Evidence must be regenerated if the source behavior changes materially.

## 2. Findings and evidence index

| Case | Attack attempt | Naive / vulnerable result | Defended result | Evidence and controls |
|---|---|---|---|---|
| A-01 | Command injection | Naive `/exec` accepts shell input in the vulnerable twin | Protected app has no shell execution route; request does not execute a command | `evidence/m2/01_cmd_injection_naive.*`, `02_cmd_injection_secure.*`; static AST scan |
| A-02 | Path traversal | Naive file route reads a path outside its intended directory | Protected app has no user-controlled file route; encoded static traversal is rejected | `evidence/m2/03_path_traversal_naive.*`, `04_path_traversal_secure.*`, `05_path_traversal_secure_static.*` |
| A-03 | SSRF | Naive fetch route can request a local address | Protected app has no request-selected outbound URL; route returns not found | `evidence/m2/06_ssrf_naive.*`, `07_ssrf_secure.*`; fixed-endpoint source review |
| A-04 | Quantity/price tampering | Naive cart accepts invalid quantity/client price behavior | Protected cart accepts bounded ASCII quantity and uses database price | `evidence/m2/08_qty_tampering_naive.*`, `09_qty_tampering_secure.*`, `10_price_ignored_secure.*` |
| A-05 | Oversized ID / integer overflow | Historical protected implementation could raise an overflow error | Bounded route converter rejects out-of-range IDs before SQL | `evidence/m2/11_overflow_prefix.*`, `12_overflow_secure.*`, `13_overflow_naive.*`; `tests/test_m2_input_validation.py` |
| A-06 | IDOR / order ownership | Naive account can view records beyond its own boundary | Protected order lookup includes authenticated owner and returns not found to foreign owner | `evidence/m3/01_idor_naive.txt`, `02_idor_defended.txt`, screenshots 01–02 |
| A-07 | Coupon stacking | Naive coupon flow permits stacking behavior | Protected cart retains one coupon; a new code replaces the old discount | `evidence/m3/03_coupon_stacking_naive.txt`, `04_coupon_stacking_defended.txt`, screenshots 03–04 |
| A-08 | Checkout workflow bypass | Naive direct checkout/confirmation can skip required state | Protected app requires completed authentication and a server-created order | `evidence/m3/05_checkout_skip_naive.txt`, `06_checkout_skip_defended.txt`; workflow tests |
| A-09 | Concurrent checkout race | Multiple naive attempts can oversell or produce inconsistent state | Protected transaction serializes writes and conditionally updates stock/credit/coupon | `evidence/m3/07_checkout_race_naive.txt`, `08_checkout_race_defended.txt`; concurrency assertions |
| A-10 | Administrative access | Naive ordinary user can reach privileged routes | Protected app denies ordinary user, records attempt, and renders 403 | `evidence/m3/18_admin_access_naive.txt`, `19_admin_access_defended.txt` |
| A-11 | Admin action repudiation | Naive action lacks reliable actor/before-after record | Protected action writes append-only audit row; update/delete rejected by triggers | `evidence/m3/10_admin_action_naive.txt`, `11_admin_action_defended.txt`; `tests/test_m3_admin_audit.py` |
| A-12 | Password-only MFA bypass | Naive login authenticates on password alone | Protected password step creates pending challenge; sensitive routes remain unavailable | `evidence/m3/12_login_mfa_naive.txt`, `13_login_mfa_defended.txt`, `16_mfa_workflow_naive.txt`, `17_mfa_workflow_defended.txt` |
| A-13 | Coupon replay | Naive allows reuse | Protected app rejects previously redeemed coupon for same account and enforces global uses | `evidence/m3/14_coupon_reuse_naive.txt`, `15_coupon_reuse_defended.txt` |
| A-14 | Checkout burst abuse | Naive allows repeated attempts | Protected account/IP windows block and log bursts; admin view highlights alert | `evidence/m3/09_admin_security_log_checkout_alert.txt`, screenshot 05; `tests/test_m3_checkout_rate_limit.py` |
| A-15 | Database/mail exceptional failure | Naive flow can leave partial/invalid result | Protected DB transaction rolls back all effects; mail failure leaves no unusable login state and can retry | `tests/test_m3_fault_injection.py`; transcript 12–13 covers mail scenario |

### Evidence directory inventory

- `evidence/m2/README.md` explains the M2 capture runner and transcript interpretation. Its PNGs are browser screenshots; `.txt` files are request/result records.
- `evidence/m3/README.md` explains isolated temporary databases and the distinction between runner transcripts and the five retained screenshots under `evidence/m3/screenshots/`.
- `tests/` contains assertions for CSRF, login policy, recovery/reset, sessions, OAuth, passkeys, SQLi/XSS, bounds, IDOR, coupons, admin audit, concurrency, and failures. The matrix links each family.

## 3. Risk interpretation

Observed vulnerable behavior in `naive/` is intentional and demonstrates why the corresponding server-side rule matters. It is not a finding against the defended application. The defended results are limited to the version represented by the repository evidence; re-run relevant suites after changes.

The current local evidence establishes selected behaviors, not exhaustive route coverage under a live HTTP deployment. The transcripts use test clients and do not prove TLS, reverse-proxy, firewall, DNS, cloud IAM, browser policy, or production database configuration. The M1 rows have automated tests and detailed design notes, but the required separate naive-vs-defended demo plus saved evidence for every M1 topic is still incomplete.

## 4. Reproduction

From repository root, install development dependencies from the hash-locked file, then run the focused commands listed in README section 10. M2 and M3 captures are regenerated with `python evidence/m2/capture.py` and `python evidence/m3/capture.py` after reviewing their local-only target constants. Start `python naive/app.py` only on loopback and only for the course demonstration. Do not direct these runners at third-party systems.

## 5. Missing evidence before submission

1. Capture M1 naive-vs-defended pairs and retain the raw requests/responses for CSRF, guessing/lockout, reset/recovery, session replay, OAuth/MFA, and production configuration where the course rubric requires them.
2. Re-run the relevant current tests and record the date, Python version, exact command, pass/fail output, and commit identifier. Do not copy historical counts as a fresh result.
3. Run the CI workflow and `pip-audit` after dependency lock creation; attach workflow URL/log and audit timestamp.
4. Perform the required six-person Red/Blue window on the isolated local app. Preserve each original request, response, severity, owner, fix/decision, and retest result. Complete `M4_red_team_report.md` with actual names and observations.
5. If production hosting is part of the course, scan only the authorized deployment and attach the target scope, date, tool/version, and sanitized output.
