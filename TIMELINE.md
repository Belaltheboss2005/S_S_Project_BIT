# SecureShop Development Timeline

This is a retrospective of the project changes visible in Git, not a proposed
work schedule. It was prepared on **23 November 2026** from the commit history
reachable through the local branches and remote-tracking branches available in
this checkout. Dates below use the commit timestamps recorded by Git
(UTC+02:00). Commit authors are shown as Git records them.

Git history also contains agent-host session snapshots/checkpoints. Those
snapshots record assistant session state, not independent SecureShop changes,
so they are excluded from the milestones below. The milestones summarize the
substantive code, test, merge, and documentation work. Git history cannot
establish uncommitted activity or confirm that a remote branch has not moved
since its last fetch.

## Project team roles

The course team is split into exactly 3 Red Team and 3 Blue Team members.
The M1–M4 labels below describe technical ownership areas and do not replace
the required Red/Blue exercise roles.

| Team | Member | Primary responsibility |
|---|---|---|
| Red Team | Belal Mahmoud | Authentication, session, OAuth, and MFA attack coverage |
| Red Team | John Nabil | Identity, configuration, and recovery attack coverage |
| Red Team | Omar Ahmed Mohamed | Supply-chain, deployment, reporting, and adversarial testing |
| Blue Team | Mohamed Ashraf | Application features, commerce logic, MFA workflow, and storefront defenses |
| Blue Team | Mohamed Hesham | Technical guidance and Blue Team defense review |
| Blue Team | Omar Mohamed Gaafar | Catalogue, cart, input validation, and Blue Team fixes |

For the Red/Blue exercise, all 3 Red Team members plan and execute authorized
attacks against the isolated SecureShop test instance. All 3 Blue Team members
observe, triage findings, implement fixes, and provide retest evidence.

## Branch snapshot at the time of review

| Visible ref | What it represents |
|---|---|
| `main`, `origin/main`, `origin/HEAD` | Current integrated history, including M4 |
| `feat/m1-hardening-integration` | Local M1/M3 integration merge, before M4 |
| `origin/feat/m1-hardening` | M1 hardening branch; its changes are included in current `main` |
| `feat/m3-idor-tests`, `origin/feat/m3-idor-tests` | M3 security/evidence branch; included in current `main` |
| `origin/feat/m2-validation` | M2 validation/evidence branch; its merge is in current `main` |

The M1, M2, and M3 branch histories are included in current `main`. The local
M1 integration branch points to the merge immediately before M4. No Git tags
were present in the checkout.

## Chronological milestones

### 18 November 2026 — Repository created

- **Initial repository snapshot (Belal Mahmoud):** created the project
  repository.
- **Early file update (Belaltheboss2005):** added another project snapshot.

### 20 November 2026 — Application baseline and M1/M2 hardening

- **Application baseline (Belaltheboss2005):** committed the working
  application with SQL injection and XSS defenses, session-token protection,
  Google sign-in, email MFA, and passkeys.
- **M1 hardening (John Nabil):**
  - Added security configuration and production startup checks, session and
    recovery/reset database support, and CSRF tokens with Origin checks.
  - Added login throttling, password policy and breach checks, and
    account-enumeration protections.
  - Added recovery codes, verified password reset, session IP-change logging,
    and impossible-travel alerts.
  - Added the M1 test suite, security notes, and README checklist.
- **M1 documentation (John Nabil):** documented the hardening changes for the
  team.
- **M1/MFA and Google follow-ups (Belaltheboss2005):**
  fixed an MFA session-table migration issue and documented a Google callback
  behavior observed during testing.
- **M2 input validation (Omar Mohamed Gaafer):**
  bounded oversized route IDs, enforced ASCII cart quantities, handled
  withdrawn products, and added input/security tests, notes, and
  naive-versus-defended evidence. The work was merged through a pull request.
- **Storefront and Python compatibility (Mohamed Ashraf):** refreshed the
  storefront and updated Python compatibility. A separate documentation
  update was also made.

### 21 November 2026 — M1 branch synchronized and database migration added

- **John Nabil:** merged the current `main` work into
  `feat/m1-hardening`, bringing the storefront and M2 work into that branch.
- **John Nabil:** added migration support for password-reset
  `email_codes` and used constant `ALTER TABLE` statements.

### 22 November 2026 — M3 defenses, M1 fixes, integration, and M4

- **M3 security and evidence (Mohamed Ashraf):**
  - Hardened checkout and coupon behavior, admin access and auditing, and
    checkout rate controls.
  - Added tests for IDOR/access workflows, coupon reuse and races, concurrent
    checkout, MFA workflows, admin auditing, and rollback/failure cases.
  - Added the M3 coverage and help-desk documents, local request/result
    transcripts, and browser evidence.
- **Belaltheboss2005:** addressed Google login clock skew, added
  startup checks/upgrades for known database schema versions, added the
  `--rb` database reset option, and refined documentation. This is the tip of
  `feat/m3-idor-tests`.
- **Additional M1 fixes (John Nabil):**
  reset per-email login failures after a correct password without resetting
  the per-IP counter, reject oversized login inputs rather than truncate them,
  invalidate pending MFA logins after credential changes, mask the address in
  registration decoys, and provide clearer CSRF refusal messages. Added
  regression tests, test isolation from a developer `.env`, and updated
  security documentation.
- **Belaltheboss2005:** ported the compatible M1 fixes into M3's
  database-backed MFA challenge design.
- **Belaltheboss2005:** merged M1 hardening with M3-preserving
  conflict resolutions. M3's database-backed challenges, broader startup
  schema-upgrade logic, and checkout protections were retained; M1's
  session-based pending-login/password-stamp design was not adopted. This is
  the tip of the local `feat/m1-hardening-integration` branch.
- **M4 (Omar Ahmed Mohamed):** added hash-locked dependency
  requirements, CI checks for dependency locks/secrets/SBOM and dependency
  auditing, dependency-lock and source-secret scan scripts, an SPDX
  dependency inventory, and production protections against demo seeding and
  destructive database resets. Added M4 security design, attack-evidence and
  Red Team report documents, a consolidated coverage matrix, and a demo
  script. This work is on `main` and `origin/main`.

### 23 November 2026 — Documentation follow-up

No substantive application commit dated 23 November was present in the
reviewed project history. The README update and this timeline are
documentation changes in the working copy and are not represented by the Git
commit list above.

## Current status recorded by the repository

- The M1/M2/M3 branch tips and M1 integration are included in the current
  `main` history. The visible branch names remain as historical refs.
- M4's files are committed, but the README records hosted CI execution and the
  six-person Red/Blue exercise as pending. Report drafts and a Red Team
  template are not evidence that the exercise has happened.
- This document records repository history; it does not claim that every
  course demonstration, hosted workflow, deployment, or team review is
  complete.
