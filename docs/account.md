# Account changes and suspension

Apply migrations in order through 0018 (MFA), 0019 (passkeys) and 0020
(QR). Deploy 0021 with **all** older Auth servers and mail workers drained.
They cannot enforce account status. Existing active sessions and clients need
no conversion. Before exposing the controls, support the new flows below,
including a signed-out return screen. Roll forward if any account is suspended.
The down migration requires all email changes expired or completed and all
accounts active.
Never reactivate users just to roll back.

## Client flow

All URLs here are relative to /api/v0. Use HTTPS and JSON. Do not log request
bodies, credentials, codes or proofs. For each POST to `/users/me/account`,
use the current Bearer and a [fresh action proof](mfa.md) for the action and
canonical target, except when completing a pending email change. Obtain one
proof per operation with password and enrolled TOTP or an eligible passkey.
It is single-use, session-specific and valid for at most five minutes. Send
the same action, proof and target. Omit target on account-wide requests.
Only a committed operation consumes a proof.

| Action | Target and result |
|---|---|
| username_change | New username, lowercased and trimmed. The UUID in user.id and JWT sub stays unchanged, including in Chat. |
| phone_change | Add or replace a phone using the existing plus-prefixed format. Send its canonical digits with the plus sign. |
| phone_remove | Current canonical phone. A stale target cannot remove another phone. |
| email_change | New email, trimmed and ASCII lowercased. Save the returned request_id. |
| email_cancel | Pending request_id. The owner can cancel from another session with its own proof. |
| email_confirm | Send only action, request_id and the emailed code on the original session. |
| account_deactivate | Stop access indefinitely until explicit reactivation. |
| account_delete | Stop access and request deletion. Save the returned cancel_before UTC Unix timestamp. |

For example, after obtaining proof for the target `alice_2`, POST
`{"action":"username_change","target":"Alice_2","proof":"<proof>"}`.
On 204 read `GET /users/me` for current values. Invalid form returns 400
before Bearer checks, wrong media type 415, stale Bearer 401, wrong proof
403, occupied or unchanged identifier 409 and expired request 410. On 429
wait for the rate-limit window. Password and confirmation attempts retain
their existing budgets.

* Username, phone and confirmed email updates preserve all sessions, factors,
  trust and deadlines. Registration and login normalization and uniqueness
  rules apply. Phone remains an **unverified login identifier** with password
  and applicable MFA. Read is_phone_verified in /users/me. Changing or removing
  it sets false. No SMS, recovery, second factor or phone ownership claim is
  available. Before enabling verification, select a provider, agree quotas,
  abuse controls and pricing, and test delivery through its sandbox.
* First email binding for legacy users and replacement share one flow.
  Requesting a change returns 200. Only the latest committed request per owner
  is usable, for at most five minutes or the configured shorter verification
  lifetime. Serialize requests with refresh. A lost response, rotation or
  expiry requires starting again. No address is reserved before confirmation.
  A concurrent claim can give 409 at confirmation. The previous address alone
  retains its existing access and recovery until commit. The change cancels
  prior resets and verification codes. An owner with no email has no email
  recovery until confirmation. Cancellation and expiry leave login unchanged.
* Successful commands create owner-only history entries without contact data.
  Verified contacts receive security alerts for identifier changes, pending
  email requests and cancellation, suspension and return. A completed email
  change also alerts the former verified mailbox without disclosing the new
  address. Other queued alerts follow the current verified address check.
  Expiry alone is silent.

## Stopping and resuming access

Confirm either suspension with your password and a fresh TOTP when enrolled.
A passkey cannot prove you can return with those credentials. During rollout
drain older writers before enabling suspension. Request a fresh proof if
an outstanding one stops working. Username-based restoration never issues
a session and works even when the sign-in policy now requires email
verification. The next sign-in still checks that policy.

Both suspension commands revoke all sessions and device trust, clear the
calling client's refresh cookie and invalidate pending confirmations,
enrollments and resets. Previously issued access loses Chat access within
[the revocation bound](chat-access.md). Discard credentials on every client.
Existing factors and recovery codes remain registered but login, password
reset and factor recovery are unavailable during suspension. Keep the current
username, password and enrolled app accessible before confirming suspension.

While signed out POST `/auth/account/restore` with username, password, fresh
totp when enrolled, and action `reactivate` for deactivation or
`cancel_deletion` for a deletion request. Trust cannot replace TOTP.
Only the matching action succeeds. Cancellation is allowed strictly before
the stored deadline (720 hours from request). A 204 restores eligibility.
No session or cookie is issued and no previous session is revived. Sign in
again. Start a fresh passkey challenge after return. Challenges issued before
or during suspension cannot sign in. Old QR approvals stay invalid because
their sessions are revoked. Previous device trust tokens remain invalid.
Neither endpoint supports a recovery-code bypass.

Deletion remains pending after the deadline. Auth retains the account,
identifiers and contacts without reuse. No physical deletion or cascade to
Chat, archives or backups is authorized. Ordinary retention of security
history (90 days locally), expired sessions and mail still applies. Before
any purge or reassignment agree a separate policy covering every replica,
Chat history, archives, restored backups and audit obligations. Test only
on disposable data. Before opening traffic on a restored database reconcile
suspensions, deadlines and identifier changes since the backup from a trusted
record or keep affected accounts blocked.

## Acceptance

* Auth HTTP with PostgreSQL checks committed identity and recovery changes,
  competing requests, account isolation, expiry and session behavior. It
  cannot establish actual SMTP delivery or termination of a Chat connection.
* Platform HTTPS checks separate Secure cookies, Mailpit delivery, recovery
  and live Chat revocation. It cannot show all transaction interleavings.
