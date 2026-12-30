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
