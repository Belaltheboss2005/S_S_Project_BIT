# SecureShop Red Team vs Blue Team Report

**Status: NOT YET RUN — fill-in report.** The repository contains local naive-vs-defended demonstrations, but no evidence of the required six-person Red/Blue exercise. Do not submit this document as a completed exercise until the fields and findings below are based on an actual team session.

## Exercise details

| Field | Record |
|---|---|
| Date and duration | `[complete after exercise]` |
| Authorized target and scope | SecureShop local protected app; specify host/port and test database |
| Out-of-scope targets | Third-party systems, real user data, production accounts, destructive load |
| Red Team (3 members) | `[names and assigned attack areas]` |
| Blue Team (3 members) | `[names and assigned defense/observation areas]` |
| Build / commit tested | `[commit hash and branch]` |
| Rules of engagement approved by | `[team/instructor]` |
| Evidence storage | `evidence/red_blue/` (sanitize cookies, credentials and personal data) |

## Rules of engagement

1. Use only the authorized loopback instance and disposable seeded database.
2. Do not test against external services, real accounts, or a shared/production database.
3. Avoid destructive denial of service, persistence, credential reuse, or collecting secrets. Use synthetic accounts and low request volume.
4. Preserve exact request and response evidence, redact tokens/passwords, record UTC/local time and the tested commit.
5. Blue Team records alerts/logs and triages findings. Fixes are made after the observation window unless the team lead stops an unsafe test.
6. Every finding receives severity, impact, reproducible steps, owner, decision, fix reference, and retest evidence. A non-reproducible hypothesis is labeled unconfirmed.

## Findings register

| ID | Severity | Attack / affected route | Preconditions and exact sanitized request | Observed result | Expected result | Evidence file | Owner / status | Retest |
|---|---|---|---|---|---|---|---|---|
| RT-01 | `[TBD]` | `[TBD]` | `[TBD]` | `[TBD]` | `[TBD]` | `[TBD]` | `[TBD]` | `[TBD]` |
| RT-02 | `[TBD]` | `[TBD]` | `[TBD]` | `[TBD]` | `[TBD]` | `[TBD]` | `[TBD]` | `[TBD]` |

## Suggested test rotation

- **Identity (M1):** wrong-password rate limits, account enumeration timing/response, CSRF/Origin, password-only challenge access, code replay/expiry, recovery reset requirements, old-session revocation, OAuth state/nonce handling, passkey challenge replay.
- **Input and browser (M2):** SQLi/XSS, oversized and Unicode values, cart ID/quantity tampering, price edits, traversal, shell metacharacters, deserialization probes, attempted user-selected fetch URL.
- **Commerce and admin (M3):** horizontal/vertical object access, coupon replay/stacking/guessing, stock/credit races, direct confirmation/workflow skips, admin audit integrity, checkout burst alerts, injected DB/mail failure review.
- **Operations/supply chain (M4):** inspect debug/config, public demo seed/reset behavior, CORS and static exposure, ignored secret file handling, unlocked dependency change rejection, scanner behavior, schema upgrade and backup/restore procedure.

For each high-risk test, record at least one protected-app result and its corresponding log/audit behavior. Use the naive twin only for attacks it intentionally demonstrates and keep it on loopback.

## Summary and sign-off (complete after the event)

- Total findings: `[TBD]`; Critical: `[TBD]`; High: `[TBD]`; Medium: `[TBD]`; Low/Info: `[TBD]`.
- Fixed and retested: `[TBD]`; accepted with rationale: `[TBD]`; open: `[TBD]`.
- Coverage gaps / constraints: `[TBD]`.
- Red Team lead: `[name/date]`; Blue Team lead: `[name/date]`; instructor review: `[if applicable]`.
