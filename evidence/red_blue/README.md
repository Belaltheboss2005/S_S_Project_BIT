# Loopback Red/Blue evidence

**Status:** automated local window completed; formal six-person team session and sign-off remain pending.

Date: 2026-12-16
Planned duration: 30 minutes
Target: `http://127.0.0.1:5051/` only
Commit: `9e4f761907d42b4339da472e76aae4655b150dcf`
Database: temporary session-state SQLite database

## Scope

In scope:
- CSRF rejection
- Login burst and temporary lockout
- SQLi-shaped search input
- Reflected XSS payload
- Oversized route ID
- Unauthenticated admin/order routes
- `.env` exposure

Out of scope:
- Third-party systems
- Real accounts or credentials
- Production databases
- Destructive load
- Persistence or secret collection

## Results

No exploitable finding was reproduced in the bounded automated pass:

| Check | Result |
|---|---|
| Missing CSRF | HTTP 400 |
| Login burst | HTTP 429 on the sixth CSRF-valid synthetic attempt |
| SQLi-shaped search | HTTP 200 with no database error or injected result set |
| Script payload | HTTP 200 with no literal `<script>` in the rendered body |
| Oversized product ID | HTTP 404 |
| Admin and order routes without authentication | HTTP 302 |
| `/.env` | HTTP 404 |

Exact sanitized request/response artifacts are stored beside this file.
