# SecureShop 12-Minute Security Demo

**Setup:** disposable database, both apps bound only to loopback, synthetic accounts. Do not expose the naive app to a network. The presenter should use current checked-in code and sanitize browser history/screenshots.

| Time | Presenter / action | Point to explain |
|---|---|---|
| 0:00–0:45 | M4 lead: state project goal and demo boundaries | This is an e-commerce application plus a deliberately vulnerable local twin. Demo accounts/data are not production credentials. |
| 0:45–1:30 | Show architecture and trust boundaries | Browser input is untrusted; database owns identity, roles, price, stock, and order state; only fixed external endpoints are contacted. |
| 1:30–2:30 | Show naive SQLi or XSS case, then protected result | Explain parameter binding, Jinja autoescape, and CSP. Use pre-captured evidence if browser setup is unreliable. |
| 2:30–3:30 | Demonstrate cart quantity/price tampering | Invalid quantities are rejected; hidden price is ignored; final price comes from database. |
| 3:30–5:00 | Login with synthetic account and show MFA gate | Correct password creates a pending challenge. Protected order/account routes remain unavailable until second factor succeeds. Never show a real code or recovery secret. |
| 5:00–6:00 | Show session/security decision | Browser carries an opaque token; database supports revocation/expiry; session does not carry role or order authority. |
| 6:00–7:30 | Show IDOR and admin authorization evidence | Another user's order is not disclosed; a regular user is denied admin access and the attempt is logged. |
| 7:30–9:00 | Show coupon/checkout race tests or evidence transcript | One-use coupon, account/global limits, transaction and conditional updates prevent replay/double spending/oversell. |
| 9:00–10:00 | Show admin audit and fault handling | Before/after mutation audit is append-only; transaction/mail failures do not leave partial commerce/auth state. |
| 10:00–11:00 | Show M4 controls | Exact dependency versions/hashes, CI lock check, secret scan, pip-audit, SBOM, production startup/reset guards, no CORS policy. State clearly which CI/audit run was actually observed. |
| 11:00–12:00 | Close with gaps and questions | Red/Blue exercise and any missing M1 evidence must be reported honestly; invite questions about trade-offs and residual risks. |

## Presenter Q&A prompts

- **Why is the MFA challenge in the database?** A browser token alone cannot authorize completion; the server can expire, bind, and consume the challenge once.
- **Why use `BEGIN IMMEDIATE` for checkout?** It reserves SQLite's write transaction before re-reading state, so competing checkouts cannot both spend the same stock, credit, or coupon allowance.
- **Why is the session token hash stored?** A database-only leak does not directly reveal a usable bearer cookie; the token has high entropy.
- **Why is HIBP fail-open?** A provider outage should not block all registration; local password checks remain. This is an explicit availability/security trade-off.
- **What does the SBOM or hash lock prove?** It records dependency identities and verifies package bytes against the reviewed lock; it does not prove a package is harmless or current.
- **Has Red Team been completed?** Answer based on the actual exercise. The current repository has a report template and local demo evidence, not a completed six-person event.

## After the demo

Record presenter names, questions, answers needing follow-up, actual duration, build commit, and any failure or deviation. Save sanitized evidence in `evidence/` and update the coverage matrix and this script only after verifying the result.
