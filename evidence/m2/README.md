# M2 attack evidence: naive vs defended

Captured on 20 Nov 2026 by `capture.py` in this folder. Each demo has a `.txt` transcript (the exact
request and response, redirects included) and a `.png` screenshot of the HTML the server returned,
with a banner naming the request and status.

| Servers | Address | Code |
|---|---|---|
| Naive (vulnerable twin) | `http://127.0.0.1:5001` | `naive/app.py` |
| Secure, with the M2 fixes | `http://localhost:5003` | branch `feat/m2-validation` (port 5000 was busy with an older server, see below) |
| Secure, before the fix | `http://localhost:5002` | `main` @ `f3b8477` |

| # | Topic | Naive: attack works | Secure: attack fails |
|---|---|---|---|
| 1 | Command injection | `01_cmd_injection_naive`: `/exec?cmd=echo COMMAND-INJECTION-WORKS & ver` ran on the server (Windows version printed) | `02_cmd_injection_secure`: 404, no endpoint and no shell call |
| 2 | Path traversal | `03_path_traversal_naive`: `/download?path=../app.py` returned the secure app's source | `04_path_traversal_secure`: 404; `05_path_traversal_secure_static`: `/static/..%2fapp.py` 404 |
| 3 | SSRF | `06_ssrf_naive`: `/fetch?url=http://127.0.0.1:5001/debug` made the server read an internal page that leaks `SECRET_KEY` and plaintext passwords | `07_ssrf_secure`: 404, no user-supplied URL is ever fetched |
| 4 | Quantity / price tampering | `08_qty_tampering_naive`: `price=1&qty=-5` gives a cart total of **$-0.05** | `09_qty_tampering_secure`: "Quantity must be a whole number between 1 and 99", cart stays empty; `10_price_ignored_secure`: `price=1` ignored, cart shows **$19.99** from the DB |
| 5 | Integer overflow on IDs | `13_overflow_naive`: n/a, naive answers "No such product" | `11_overflow_prefix` (+ `_server_log.txt`): **before** the fix → HTTP 500, `OverflowError`; `12_overflow_secure`: **after** the fix → 404 |

## Reproduce

```bash
python naive/app.py                                    # terminal 1, port 5001
python -m flask --app app run --host localhost --port 5003   # terminal 2, this branch
# terminal 3: a checkout of main (before the fix) with its own DB, e.g. a git worktree:
#   git worktree add ../prefix origin/main && cd ../prefix && flask --app app init-db
#   python -m flask --app app run --host localhost --port 5002
SECURE_URL=http://localhost:5003 python evidence/m2/capture.py
```

Needs Microsoft Edge (headless screenshots) and `requests`.

**Pitfall found while capturing:** an older `python app.py` was still listening on port 5000, and a new
server on the same port did not take over, so the first capture silently hit old code. Check with
`Get-NetTCPConnection -LocalPort 5000 -State Listen` before recording, or use another port as above.

`capture.py` uses `subprocess` to launch Edge. It lives outside the app, and the secure-app scans in
`tests/` skip it, so it does not count against the "no shell calls" rule.
