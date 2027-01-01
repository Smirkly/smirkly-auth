# Sign in on a new installation

Use two separate HTTPS clients. Keep the existing account and its cookie jar
on the phone. Start with an empty jar on the desktop. Every QR message is a
JSON POST to `/api/v0/auth/qr`. Never include the contents of either screen,
links, secrets, cookies or proof values in logs or analytics. Store the sign-in
result using the same protected, account-specific storage as password sign-in.

## Desktop

1. Send `{"action":"create","device":{"name":"Office","client_type":"desktop","os_version":"15","app_version":"1.0"}}`.
   Use a new installation without a binding. Never attach a Bearer token to
   desktop requests. The server allows 64 creations per address in 120 seconds.
   Stop on 429.
2. Keep `id` and `secret` in private memory. Render **only** the returned
   `link` in a locally generated QR. Show the eight-character `match` next
   to it. Do not send the link to a rendering service. It has the form
   `smirkly://login#<id>.<scan>` and contains no credentials for collection.
3. Poll with `{"action":"status","id":"<id>","secret":"<secret>"}`. Use the same
   shape with `cancel` to stop or `collect` once the phone approves. Limit
   polling to once a second. Stop at a terminal state or after 120 seconds
   from creation. Polling, scanning and approval never extend that deadline.
4. Only the first successful collection returns the usual `SignInResponse`
   with a new binding, access token and Secure HttpOnly refresh cookie.
   The phone retains its session and original deadline. The new family has
   its own 30-day window. One new-device history event also queues an alert
   for the verified email address. QR sign-in makes no AAL2 claim.

## Phone

1. Read the fragment in the signed-in client. Accept only the specified
   scheme, host, canonical UUID and 43-character base64url scan credential.
   Never follow a supplied origin. Use the configured HTTPS Auth origin.
   POST `{"action":"scan","id":"<id>","scan":"<scan>"}` with the selected
   account's Bearer token. The first successful scan claims the link for
   this exact session. If the response is lost, send `status` with only
   `id` and the same Bearer to recover the preview.
2. Display the returned username and the claimed device details as untrusted
   text. Ask the person to compare `match` with their own desktop and explicitly
   authorize that device. Decline an unexpected prompt even if the labels look
   familiar. Send `{"action":"reject","id":"<id>"}` on refusal or mismatch.
   Both rejection and desktop cancellation can stop an approved request until
   collection wins the transaction.
3. Only on consent, obtain a [one-time action proof](mfa.md) for `qr_approve`
   with the exact request UUID as target. POST
   `{"action":"approve","id":"<id>","match":"<match>","proof":"<proof>"}`.
   Keep the same Bearer session through collection. After a refresh, logout,
   session revocation or account suspension, restart with a fresh request.
   An account switch cannot transfer a previous scan. Reject before switching.

## Status and retries

| State | Meaning |
| --- | --- |
| waiting | Ready for one scan |
| scanned | Bound to one account and session, waiting for explicit approval |
| approved | Eligible for collection while the session and request remain valid |
| rejected | Phone refused, terminal |
| cancelled | Desktop cancelled or collection detected stale authorization, terminal |
| expired | Deadline elapsed before collection, terminal |
| collected | A family was already issued, terminal |

A state response never contains tokens. Repeating collection or racing a
cancellation returns the winning state. After losing a collection response,
check status. If approved, try collection again. If collected and the new
cookie was saved, refresh once in the same isolated jar. Otherwise revoke
the abandoned desktop session from **Settings > Devices** on the phone and
start a new request. An unsaved device binding cannot be recovered.

Malformed JSON shapes return 400, unsupported media 415 and missing or stale
phone credentials 401 with a Bearer challenge. Wrong credentials, reused scan
links, account switches and mismatches return 403 `auth.qr.denied`. A failed
action proof returns 403 `auth.invalid_action_proof`. Keep secrets out of
URLs, including query strings.

## Deployment and verification

Apply `0019_passkeys`, `0020_qr_sign_in`, [`0021_account`](account.md) and
`0022_credential_events`, then `0023_pending_budget` in order. Check readiness on the private
monitor and drain older replicas before enabling clients. Existing password,
refresh and reauthentication requests stay unchanged. For rollback, disable
new requests, allow two minutes for pending flows to finish, stop QR-capable
servers and follow reverse migration order. Dropping this table discards
outstanding requests. Already issued sessions remain subject to normal
revocation. Never restore pending requests from a backup. Creation removes up
to 64 rows whose deadline passed more than one day ago. An idle database
retains these rows until new requests arrive.

Use Auth `tests/functional/test_qr.py` for HTTP and PostgreSQL checks and
Platform `make test-auth-qr-e2e` for two independent cookie jars, Mailpit,
simultaneous actions and loss of a successful response.
