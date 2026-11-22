# M2 security notes: catalogue, cart, injection and input validation

Owner: M2. This file records the M2 defences, the topics that are N/A for this app and why, and
the evidence for each. Use it as the source for the M2 rows of the Security Coverage Matrix.

Evidence for every claim is in `tests/test_m2_input_validation.py` (51 checks), plus the
SQLi/XSS suite `tests/test_injection_xss.py`.

```bash
python tests/test_m2_input_validation.py
```

---

## 1. Matrix rows

| # | Attack | Root cause it addresses | Defence | Code | Evidence |
|---|---|---|---|---|---|
| M2-1 | Integer overflow on IDs (`/product/99999999999999999999` → 500) | Flask's `<int:>` accepts any number of digits; SQLite INTEGER is signed 64-bit, so the driver raised `OverflowError` inside the view | `BoundedIntConverter` replaces `int` for every route: IDs must be 1..2⁶³−1 or the URL does not match (404 before any SQL runs) | `converters.py`, `app.py` | §"BOUNDS: integer IDs": all 9 ID routes × {0, 2⁶³, 25 digits} → 404. Fails if the converter is removed (checked) |
| M2-2 | Quantity tampering (0, negative, huge, `1e2`, `+5`, `٣`) | `int()` accepts signs, spaces, underscores and non-ASCII digits | Whitelist: 1–2 ASCII digits, then 1 ≤ qty ≤ 99, then stock check | `cart/cart.py` `parse_qty` | 19 bad values rejected by the parser and live on add and update |
| M2-3 | Withdrawn product kept/updated in cart | `update` checked stock but not `active` | `update` requires `active = 1` and drops the line otherwise; `add`, detail page and search already required it | `cart/cart.py` | §"inactive products" |
| M2-4 | Email truncation (lab) | A DB column or code that silently cuts a long address can make two addresses collide | 255+ chars rejected with an error at register and newsletter, never truncated; 254 (RFC 5321 max) accepted | `identity/auth.py`, `commerce/marketing.py` | §"email length": 255 rejected and no row stored; 254 stored exactly |
| M2-5 | Long-input / resource abuse in search | Unbounded text into a LIKE scan | Search capped at 100 chars, category at 50, coupon at 40; `%`, `_`, `\` escaped | `catalog/catalog.py`, `cart/cart.py` | 5000-char search/category and 100 000-char coupon all handled |
| M2-6 | Command injection | — | **N/A by construction:** no `subprocess`, `os.system/popen/exec*/spawn*`, `eval`, `exec`, `compile`, `__import__` or `shell=True` in the secure app | — | AST scan (static) + `/exec` 404 and shell metacharacters in search are plain text |
| M2-7 | Path traversal | — | **N/A by construction:** no route opens or serves a file; the only `open()` is `.env` in `config.py` (path from `__file__`); `/static` uses Werkzeug `safe_join` | — | AST scan: no file call takes `request` data; 10 encoded traversal variants on `/static` all 404 |
| M2-8 | SSRF | — | **N/A by construction:** only two outbound HTTP calls, both to fixed `https://` hosts (Google token endpoint, HIBP range API); SMTP host from server config | `identity/google_login.py`, `identity/passwords.py`, `services/mailer.py` | AST scan: every URL is a constant or a constant-host f-string, none reads `request`; `/fetch` 404 |
| M2-9 | Insecure deserialization | — | No `pickle`, `marshal`, `shelve`, `yaml`, `dill`, `jsonpickle`. Flask session is HMAC-signed JSON (`TaggedJSONSerializer`) | `app.py` (Flask default) | AST scan; forged pickle cookie ignored; tampered signed cookie discarded |
| M2-10 | Buffer overflow / off-by-one | — | **N/A:** Python is memory-safe (bounds-checked, no manual memory). The real risk at the language boundary was M2-1, now fixed. Off-by-one edges are tested explicitly | — | Edge tests: qty 1 and 99 accepted, 0 and 100 rejected; email 254 accepted, 255 rejected; ID 2⁶³−1 OK, 2⁶³ refused |
| M2-11 | Log4Shell (JNDI lookup in logs) | — | **N/A:** no Java/Log4j. Python `logging` never evaluates message text; user input is only passed as `%s` arguments | — | `import` scan shows no Java bridge; documented |

## 2. Already in place before this round (M2 files)

- **SQL injection:** every query uses `?` placeholders; `sql +=` only appends constants;
  LIKE wildcards escaped with `ESCAPE '\'` (`catalog/catalog.py`). Evidence: `test_injection_xss.py`.
- **Price tampering:** the cart stores only `{product_id: qty}`; prices are read from the DB
  in `cart_lines()` and again inside the checkout transaction (`commerce/orders.py`).

## 3. Found during this round

| Finding | Severity | Status |
|---|---|---|
| Any `<int:>` route with an ID above 2⁶³−1 crashed with `OverflowError` (HTTP 500, stack trace in the server log). Affected catalogue, cart, orders and admin routes. | Low (DoS of one request, log noise; debug is off so no trace reached the user) | Fixed: M2-1 |
| `cart.update` accepted a product an admin had withdrawn. | Low | Fixed: M2-3 |
| Unicode digits (`"٣"`) were accepted as quantities by `int()`. | Informational | Fixed: M2-2 |
| Older database files could be missing authentication/session columns or tables, causing runtime errors. | Resolved | Startup applies constant, idempotent schema updates in a transaction and preserves existing rows; legacy email-code rows are copied when its reset-purpose constraint is updated. |
| Schema migration SQL was assembled from a column name and definition. | Informational | Fixed: migrations now execute complete constant `ALTER TABLE` statements; `test_injection_xss.py` passes. |

## 4. Naive-vs-defended demos

**Captured:** transcripts and screenshots for every row below are in
[`evidence/m2/`](../evidence/m2/README.md), recorded with `evidence/m2/capture.py`.

Run `python naive/app.py` (port 5001) and `python app.py` (port 5000), then send the same
request to both. Save both responses as evidence.

| Topic | Naive (attack works) | Secure (attack fails) |
|---|---|---|
| Command injection | `GET http://127.0.0.1:5001/exec?cmd=whoami` | `GET http://localhost:5000/exec?cmd=whoami` → 404 |
| Path traversal | `GET http://127.0.0.1:5001/download?path=../README.md` | `/download` → 404; `/static/..%2fapp.py` → 404 |
| SSRF | `GET http://127.0.0.1:5001/fetch?url=http://127.0.0.1:5000/` | `/fetch` → 404 |
| Quantity tampering | Add to cart with `qty=-5` or hidden `price=1` | "Quantity must be a whole number between 1 and 99" |
| Integer overflow | Not reproducible there (naive formats the ID into SQL text, so it answers "No such product"). Demo it on the secure app: `git checkout main` → `/product/99999999999999999999` → 500 | On `feat/m2-validation`: same URL → 404 |
