# Account installations and security events (#68, stage B)

## Client rollout

Use a fresh database or upgrade from version 0016 or earlier. Recreate
disposable test databases that ran a pre-release 0017. Migration tools
skip a version already recorded as applied, leaving the activity backfill
and alert eligibility view missing. For retained data, restore a pre-0017
backup on a separate database and rehearse the upgrade there first.

Stop the old workers first. They discard unknown mail templates. Apply
migration 0017 and update all Auth servers and workers before opting clients in. Keep existing session storage isolated by account and sign-in.
Clients sending the original three fields to POST /api/v0/auth/token receive
the same JSON, Bearer and refresh cookie as before. Each such password sign-in
registers a separate unknown installation. Migration 0017 preserves existing device records and restores their most
recent activity from session creation and last-use times.
Rolling back the binary preserves v0 sessions. Stop using the extension first.
The down migration discards bindings, history and security alert jobs. Back up before reverting it.

A client can add the following object to a password sign-in.

```json
{"device":{"client_type":"desktop","name":"Рабочий компьютер","os_version":"macOS 15","app_version":"1.0"}}
```

All four fields are required. The name and versions are nonblank display
strings of 1–80 Unicode code points without C0, DEL or C1 controls.
Emoji sequences can contain a zero-width joiner. Each code point counts. Allowed client types are
web, android, ios and desktop. Treat every label as untrusted display text.
Never use a client identifier, IP, fingerprint or label to infer ownership.

On first use store the top-level response field `device_binding` in protected
storage scoped to the signed-in account on this installation. Supply it as
`device.binding` on later password sign-ins. Keep the existing secret when
the field is omitted from the response. A lost, expired, wrong-account or
unrecognized secret creates a new device and a replacement secret. The server
stores only a keyed verifier scoped to this account. Password authentication
is still required. A binding grants no access or MFA exemption. Each password
login starts a fresh family, even when reusing the device. Refresh and
reauthentication keep both family and device. An owner's rename survives
subsequent logins. Never log any part of token requests or responses.

## Bearer operations under /api/v0/users/me

* GET /devices returns devices with id, name, client_type, os_version,
  app_version, last_seen_at (UTC), current, bound, trusted, actions and active
  sessions (id, family_id, current). Activity updates follow session activity
  throttling. Devices with no metadata display as unknown. Inactive devices and
  bindings age out after 90 days unless a session remains active.
* PATCH /devices/{device_id} accepts only {"name":"My tablet"}.
* DELETE /devices/{device_id}/binding forgets the binding, preserving sessions.
* DELETE /devices/{device_id} forgets the binding and revokes every active
  family there. Clear the cookie when this includes the caller. Refresh with
  the saved cookie and API use with an old Bearer will fail. [Updated Chat](chat-access.md)
  checks access within 30 seconds. Older instances can accept the JWT until expiry.
* To revoke one family use DELETE /sessions/{session_id} with the displayed sid.
  A rotated sid still identifies that family. [Separate trust grants](mfa.md)
  add a trusted_until timestamp and can be revoked independently.
* GET /security-events returns the latest 90 days in descending event ID order.
  Send limit (1–100, default 20) and pass next_before as before for the next
  page. IDs are decimal strings from 1 through 9223372036854775807 without
  leading zeros. Each cursor excludes its own event. A null cursor ends paging.
  Each entry contains id, type, occurred_at (UTC), outcome and nullable device_id.
  History covers successful and rejected password sign-ins for identifiable
  owners, explicit session revocations, binding removal and password changes.
  Factor enrollment, recovery-code replacement and trust changes also appear.

Mutations return 204. Repeating deletion with an active caller is safe. Unknown
or foreign devices return 404 (auth.device_not_found). Invalid device or
pagination input returns 400 (auth.device.validation_failed or
auth.token.validation_failed). Missing/invalid Bearer returns 401 with challenge.
Use application/json for PATCH. Unsupported media types return 415.

Security events commit with the corresponding state change. New devices,
binding removal and password changes enqueue mail to the verified address
with UTC time and directions to the device list. Alerts use English until
an account language preference exists. Claims recheck the verified recipient
and event owner before SMTP. Routine rotations and
recognized logins send no alert. Retries reuse one outbox job per event.
SMTP acceptance during a transport failure can still lead to repeat delivery.
History exposes no IP, user agent, raw login identifier, verifier or secret.
The retention report counts expired records. Physical deletion remains gated
on the stage A copy rehearsal.

## Acceptance

Auth HTTP and PostgreSQL cover client compatibility, persisted effects, owner
isolation, metadata validation, retained family identity, paging and retries.
Platform HTTPS with independent cookie jars and Mailpit verifies actual cookie
rejection and delivery. A separate Auth test starts a private worker against
a local SMTP receiver and checks the alert body and final queue state.


## Credential failure history

Apply migration 0022 before deploying this binary. Drain current writers
before downgrading to a compatible 0021 release. History entries remain.
A rejected password sign-in or its rejected TOTP produces `sign_in`.
A rejected proof, reauthentication, recovery or account return credential
produces `action_confirmation`. Only known owners see these failures.
A prompt for a missing second factor is not a failed code. Events carry
neither credential values nor the target. Older entries keep their original
classification. Clients should render unknown event types generically.
