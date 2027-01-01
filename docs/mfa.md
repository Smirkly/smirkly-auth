# Confirming an action

Keep ordinary Bearer and refresh credentials for messaging. Acquire a separate
proof immediately before each sensitive operation. Send credentials over TLS
in JSON bodies only. Never log, cache or persist proofs or TOTP codes.

1. POST `/api/v0/users/me/action-proofs` with the current Bearer and JSON
   `{"action":"recovery_codes","password":"<current password>"}`. Add
   `target` for operations with a specific object and `totp` for accounts
   with an active TOTP factor. A verified email does not satisfy this check.
2. On 200, use the returned `proof` immediately in the target JSON request.
   The maximum `expires_in` is 300 seconds. A proof never rotates tokens,
   changes the original authentication time or extends a session. A rotated
   or revoked session cancels its proofs. Serialize refresh and confirmation.
3. For example, POST `/api/v0/users/me/recovery-codes` with the same Bearer
   and `{"proof":"<proof>"}`. Store the returned eight `codes` offline.
   Activate TOTP first. Without an active authenticator this returns 403.
   Only verifiers are kept. Reissuing replaces the entire previous set.
   If a response is lost, obtain fresh confirmation and replace the set.

## Consumer contract

In the same transaction as the mutation, call
`AuthenticationService::ConsumeActionProof(tx, context, action, target, proof)`.
Use the action constant and the actual canonical object being changed, never
a caller-selected action or a separate unchecked target. The method locks the
owner and active session and deletes the matching unexpired verifier. A rollback
preserves the proof. A stale Bearer returns 401. Wrong owner, session, purpose,
target, expired or reused proof returns 403 `auth.invalid_action_proof` with
a valid Bearer. No endpoint exchanges proofs for a general session.

| Action | Exact target string |
|---|---|
| username_change, email_change, phone_change | normalized new value |
| email_cancel | pending request identifier |
| phone_remove | current normalized phone number |
| account_deactivate, account_delete | empty |
| qr_approve | request UUID |
| totp_enroll, totp_disable, recovery_codes | empty |
| device_trust | device UUID |
| passkey_add | chosen name |
| passkey_remove | credential identifier |

Absent target means empty. Actions reserved for future consumers grant no
standalone privilege. For passkey confirmation, bind action, target, account
and session to the server-side challenge at creation. After verifying RP,
origin, challenge, account, purpose, user presence and verification, consume
the challenge and issue the proof in one transaction. Use the same proof
consumer as password and TOTP. A password alone does not establish AAL2.

## Acceptance checks

Use Auth HTTP with real PostgreSQL to observe replay, expiry, context isolation
and the committed state under concurrency. Platform HTTPS additionally checks
Secure cookies, real delivery and the client-visible deadlines. A database-only
check cannot confirm the browser origin or authenticator ceremony.

## Rollout and rollback

1. Deploy clients that understand `auth.mfa_required` and support saving a
   fresh code set, printing it offline and using it to recover. Unenrolled
   users can keep using the original password, refresh and reauthentication
   requests. Enable enrollment only once every supported client can handle it.
2. Provision `auth.totp_key` via secdist on every Auth instance. Generate 32
   independent cryptographically random bytes, encoded as 64 hex characters.
   Platform provisions it with `make init`. Back up this key separately from
   PostgreSQL. Reuse the exact key across restarts. A malformed configured key
   prevents startup. Without a key ordinary v0 users can still sign in,
   enrollment and TOTP checks fail closed with 503. A wrong key also prevents
   verification. Restore the correct key and restart before retrying. Do not
   silently create a replacement key for an existing database.
3. Drain all pre-0018 servers and workers. Apply migration 0018, then start
   the new servers and workers and check readiness. A mixed fleet allows old
   servers to bypass MFA. No existing sessions are revoked by migration.
   Discard disposable databases that ran an intermediate 0018.
4. Rolling back to a binary without MFA is unsafe for enrolled accounts. The
   down migration refuses this case. Keep the enforcing build running and
   roll forward. If no account is enrolled, drain the service, back up, apply
   the down migration and restart the earlier build. This discards stored
   recovery codes, active proofs and unconfirmed enrollments.

## App enrollment and sign-in

All routes below are relative to `/api/v0`. Keep the account username
available in the recovery instructions. The same username works on legacy
accounts without email. Alerts go to the verified address when available.

* POST `/users/me/totp/enroll` with a `totp_enroll` proof. Import the returned
  Base32 `secret` into an authenticator app with HMAC-SHA1, six digits and a
  30-second step. Do not send it to a QR rendering service. It is returned
  only once. The existing sign-in policy stays in force until confirmation.
* Within five minutes, POST `/users/me/totp/confirm` in the same session with
  `enrollment` and `totp`. This replaces any previous seed, invalidates older
  proofs and trust, revokes other session families and returns eight new
  recovery codes. Store the new set offline. Retain the previous authenticator
  until successful confirmation. If the response is lost, use the new app
  and a fresh proof to replace the codes.
* A password request for an enrolled account returns 403 `auth.mfa_required`
  without access token or refresh cookie. Repeat the password request with
  the six-digit `totp` string. Password reauthentication requires the same
  check. Refresh keeps the original deadline. Wait for a new code before
  using another operation. The server accepts at most one adjacent step of
  clock skew and rejects the accepted counter and all earlier counters across
  sign-in, reauthentication and action proofs. This follows the replay rule in
  [RFC 6238 section 5.2](https://www.rfc-editor.org/rfc/rfc6238.html#section-5.2).
* A wrong or replayed factor returns 403 `auth.mfa_rejected`. Five rejected
  attempts per owner block verification until 15 minutes after the first
  failure. Stop retrying on 429. Password checks also retain their existing
  identifier, user and IP budgets. Invalid JSON shapes return 400 before any
  session activity. APIs requiring JSON return 415 for other media types.
* To stop using the app, POST `/users/me/totp/disable` with a `totp_disable`
  proof obtained with a fresh factor. This drops the seed, all recovery
  codes, trust and other proofs. The password remains a working method.
  A password reset revokes sessions, trust and pending enrollments while
  retaining active MFA and the saved recovery set.

## Losing the authenticator

1. POST `/auth/totp/recover` with `username`, current `password` and one
   offline `code`. The response contains only a new seed, an enrollment token
   and its lifetime. A claim reserves a code exclusively for five minutes.
   If a response is lost, wait for expiry before retrying. The previous
   authenticator still works. A password reset cancels any claim.
2. POST `/auth/totp/recover/confirm` with `enrollment` and the new app's
   first `totp`. This transaction replaces the seed and **all** codes, drops
   outstanding proofs and trust, ends every session and queues notifications.
   Save the returned codes. Neither recovery step produces a signed-in session.
   Sign in with the password and a fresh code from the replacement app.
3. A recovery code cannot disable MFA or authorize other changes. Without
   an app or a saved recovery code, this workflow cannot regain access.
   Email alone never removes the enrolled factor.

## Trusting one installation

With an enrolled app, use a current bound device and a `device_trust` proof
for its UUID. POST `/users/me/devices/{device_id}/trust`. Protect the returned
`trust_token` separately from the password and the installation binding.
It lasts 30 days from this explicit grant, without sliding renewal. It can
replace the app code only on password sign-in presenting that exact
`device.binding`. Never send both `totp` and `trust_token`. A familiar name
or a binding alone grants no trust. An expired or rejected token should be
discarded before repeating the request with TOTP.

The device list exposes `trusted` and, while trusted, `trusted_until` in UTC.
DELETE the same trust URL to remove it remotely without ending a session.
For a lost device, DELETE the device URL to clear binding and trust and end
all of its sessions. Separately replace any lost authenticator. Authenticator
changes, recovery and password changes revoke trust. A trust token cannot
reauthenticate or confirm sensitive actions. Verified email recipients get
alerts about granting and revoking trust, code replacement and app changes.

## Assurance review

This release makes no AAL certification claim. Its comparison uses
[NIST SP 800-63B-4 sections 2 and 4](https://pages.nist.gov/800-63-4/sp800-63b.html).
An AAL2 deployment must offer a phishing-resistant option. Its recommended
reauthentication limits are 24 hours overall and one hour idle. This release
keeps ordinary messaging sessions at 30 days and grants no general elevated
session. See [passkey verification and browser coverage](passkeys.md) for the
separate WebAuthn rollout.

| Flow | AAL1 considerations | AAL2 gaps and evidence |
|---|---|---|
| Password login or reauthentication | Single knowledge factor, throttled, starts a new overall window | Password alone is insufficient. Verify v0 compatibility in `test_token_contract.py`. |
| Password and app | Password plus possession of the seeded app, replay checked under owner lock | TOTP is phishable. Check replay and required-factor responses in `test_mfa.py`. |
| Password and trusted installation | Additional revocable possession secret scoped to sign-in | A copyable bearer secret gives no phishing resistance. Check binding, expiry and revocation separately. |
| First binding | Confirm the password and the app's initial code. Queue a security alert. | Bootstrap has only one previously registered factor. Verify no earlier activation in `test_mfa.py`. |
| Sensitive action or replacement | Require the current session, password and enrolled factor where enabled | A five-minute, single-use, targeted proof raises no session-wide assurance. Test races and rotation in `test_mfa.py`. |
| Recovery | Password plus offline high-entropy code grants only re-enrollment | No general authentication result. Platform `make test-auth-mfa-e2e` exercises Secure cookies, mail and sign-in after loss. |

The server stores SHA-256 verifiers of independent 256-bit random tokens,
including codes and proofs. OpenSSL AES-256-GCM protects a 160-bit random
TOTP seed at rest with a fresh 96-bit nonce, a 128-bit tag and the account ID
as authenticated data. A deployment review still needs to assess client
storage, protected transport and operational key protection.
