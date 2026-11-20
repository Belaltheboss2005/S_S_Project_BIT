# Naive SecureShop — intentionally vulnerable demo

**Never deploy this. Never expose it beyond your own machine.** It is the
defence-stripped twin of the secured app in the project root, kept only so the
team can show that each course attack works on a naive implementation and then
fails on the real app (brief §3 and §6.3).

## Run it

```bash
python naive/app.py          # http://127.0.0.1:5001
```

The real, defended app is still:

```bash
python app.py                # http://localhost:5000
```

The naive app uses its own database at `naive/instance/naive.db` (git-ignored).
It only depends on Flask, which the real project already requires.

## What was deliberately removed

| Attack / topic | Where to try it in `naive/` | How the real app stops it |
|---|---|---|
| SQL injection | `/?q=' OR '1'='1`, `/login` email `admin@secureshop.local' --`, `/register` with quotes | Bound parameters in `db.py` + every module; static AST scan in `tests/test_injection_xss.py` |
| Reflected XSS | `/?q=<script>alert(1)</script>` | Jinja autoescape + CSP in `app.py` |
| Stored XSS | Admin → Add product with name `<img src=x onerror=alert(1)>`, then `/` | Autoescape + CSP; no inline scripts/handlers |
| Plaintext / weak passwords | `/debug` shows every password | Salted scrypt in `identity/auth.py` |
| Hardcoded secret | `app.secret_key = "naive-demo-secret"` | `SECRET_KEY` from environment / git-ignored `.env` in `config.py` |
| No MFA, direct login | `/login` logs you in immediately | Password step + email code/passkey in `identity/mfa.py`, `identity/passkeys.py` |
| Cookie tampering / session hijack / privilege escalation | Change the `uid` cookie to `1` | Opaque rotating token, UA binding, server-side revocation in `identity/sessions.py` |
| Session replay / fixation / no timeout | Copy the `uid` cookie and reuse it forever | Rotation, idle/absolute timeouts, single-use codes in `identity/sessions.py` |
| Price / quantity tampering | Hidden `price` field on Add to Cart; negative or huge `qty` | Prices re-read from DB, qty 1–99, transactional checkout in `cart/cart.py`, `commerce/orders.py` |
| Coupon stacking / replay | `/coupon/apply` with `WELCOME10,SAVE10` | One coupon, `uses_left`, per-user limits still to be added (README §6.1) |
| Workflow bypass / client total | POST `/checkout` with any `total` | Server re-reads cart, stock, credit, coupon inside `BEGIN IMMEDIATE` |
| IDOR / broken access control | `/orders` and `/order/1` show everyone's orders | Ownership checks return 404 for other users' IDs |
| Admin identity bypass | `/admin` → reset any password with no proof | Admin action logging + verified-identity step still to be added (README §6.1) |
| Infinite money | `/admin` → add any amount of credit | Admin credit is still an open Phase 3 item (README §6.1) |
| Command injection | `/exec?cmd=whoami` | No shell calls in the real app; code-scan evidence planned |
| Path traversal | `/download?path=../README.md` | No file-serving endpoint in the real app; code-scan evidence planned |
| SSRF | `/fetch?url=http://127.0.0.1:5000/` | Only fixed Google endpoints are contacted; no user-supplied URLs |
| Debug / misconfiguration | Debug console enabled, `/debug` prints secrets | `debug=False`, generic errors, security headers in `app.py` |
| CSRF | Any POST form has no token | `SameSite=Strict` auth cookie, passkey API guard; form tokens still to be added |
| Rate limiting / brute force | Unlimited `/login` and `/register` attempts | MFA + email-code lockout exist; login rate limiting still to be added |
| Auditing / repudiation | No log of who did what | `security_events` in `identity/sessions.py`; admin-action logging still to be added |

## Rule for demos

Keep this folder out of the secured app's import path. The secure test suites
explicitly exclude `naive/` from their static scans, so its intentionally bad
SQL and raw HTML cannot weaken the real build's checks. When you record attack
evidence, capture the request and result here, then the same request failing on
`http://localhost:5000`.
