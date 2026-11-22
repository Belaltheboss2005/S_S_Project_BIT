# M3 Help-desk Identity Recovery Policy

## Non-negotiable rules

- Support staff must never ask for or accept a password, email verification code, passkey
  assertion, recovery code, or session cookie.
- Support staff must not impersonate a user, skip MFA, change the registered email address, or
  modify authentication data directly in the database.
- The application has no privileged help-desk reset route. Admin access does not grant permission
  to bypass a user's authentication factors.

## Approved recovery

1. Direct the user to the self-service password reset.
2. The user must prove control of the existing verified email address with a current one-time code
   and provide one unused recovery code.
3. A successful reset invalidates existing sessions, changes the password, notifies the account's
   existing email address, and still requires MFA on the next login.
4. If the user cannot provide both proofs, do not reset or transfer the account. Keep the account
   locked and escalate the case for identity proofing outside the application; access is restored
   only after that proofing and a separately approved, fully audited recovery process exists.

## Evidence and implementation boundary

This policy is not a request for support staff to make manual database changes. Until an audited
recovery workflow is implemented, the application deliberately fails closed. The existing
self-service requirements are exercised in `tests/test_m1_hardening.py` §6: email code alone is
insufficient, a valid recovery code is required, prior sessions are revoked, and MFA is still
required after reset.
