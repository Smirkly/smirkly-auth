# Passkeys for Smirkly

A user can register up to 16 named, discoverable ES256 credentials. The
browser requests user verification every time. Auth stores the public key,
credential ID, owner, display name, signature counter, backup flags and time
of last successful use. A synchronized passkey can work on multiple
installations. Device binding, device trust and passkey registration remain
separate. Biometric samples and private keys stay outside Auth.

## Deploy and roll back

1. Install libfido2 1.13 or newer with pkg-config metadata. On Ubuntu 24.04
   the build uses `libfido2-dev` and the runtime uses `libfido2-1`. Rebuild
   existing developer containers and production images. The shared Ubuntu
   package list also covers CI and both Dev Container configurations.
2. Apply `0019_passkeys` and all later migrations required by the binary.
   Confirm readiness on the private monitor. Retain the MFA key, verified
   email delivery and [recovery path](mfa.md) on every replica.
3. Set `passkey-origin` in Auth config variables, for example
   `https://auth.example.com`. Use the exact public HTTPS origin with the
   lowercase DNS host and any non-default port, without a path or trailing
   slash. The RP ID is that host. Use one stable domain across replicas.
   A host change requires registering credentials again. Restart Auth after
   changing the setting. The production default is empty, which disables new
   ceremonies. The development fallback is `https://localhost:18443`.
4. Serve the client and API on that origin. Enable the UI after the server
   rollout. Keep password and TOTP available for unsupported clients or lost
   devices. Smoke-test enrollment, sign-in, a targeted action, removal and
   both notification emails with a test account.
5. To pause the rollout, clear the origin on all replicas and restart.
   Preserve the schema and registrations. Keep an account-aware binary that enforces
   [0021 suspension](account.md) and apply 0022 for credential events.
   Never fall back to a binary that ignores account status. Drain passkey
   notifications before any permitted downgrade. The down migration deletes registrations and
   outstanding challenges. Reserve it for disposable or empty deployments.
   Reconcile removals since any backup before enabling passkeys on a restore.

## Client flow

All paths below start with `/api/v0`. Use JSON over same-origin HTTPS.
Never log, cache or persist challenges, assertions, action proofs or codes.
Serialize refresh with ceremonies. A registration or confirmation belongs
to the original live Bearer session, including its session identifier.

1. For the first key, get a [single-use proof](mfa.md) with action
   `passkey_add` and target equal to the exact chosen name. Require the
   current password and the app code if TOTP is enabled. A previously
   registered passkey can also authorize another registration. POST
   `/auth/passkeys/options` with Bearer and
   `{"purpose":"register","name":"Travel laptop"}`.
2. Pass the options to the browser. Send only the specified properties to
   POST `/auth/passkeys/finish` with the original Bearer and proof. A 204
   registers the key. A verified email address receives an alert. If the
   response is lost, check the list before trying again.

```js
const publicKey = PublicKeyCredential.parseCreationOptionsFromJSON(options);
const credential = await navigator.credentials.create({publicKey, signal});
const {clientDataJSON, authenticatorData} = credential.toJSON().response;
const body = {
  purpose: "register", challenge: options.challenge, id: credential.id,
  clientDataJSON, authenticatorData, proof
};
```

3. To sign in, POST `{"purpose":"sign_in"}` to the same options endpoint
   without Authorization. The authenticator selects the account. To confirm
   a sensitive operation, use Bearer and send, for example,
   `{"purpose":"confirm","action":"totp_enroll"}`. Use a password and
   any enrolled TOTP to confirm account suspension. Include the exact
   target for an object-specific operation. The server stores the action and
   target with the challenge. Submit the assertion to the finish endpoint
   with the same authorization mode.

```js
const publicKey = PublicKeyCredential.parseRequestOptionsFromJSON(options);
const credential = await navigator.credentials.get({publicKey, signal});
const {clientDataJSON, authenticatorData, userHandle, signature} =
  credential.toJSON().response;
const body = {
  purpose, challenge: options.challenge, id: credential.id,
  clientDataJSON, authenticatorData, userHandle, signature
};
```

4. Sign-in returns a normal session and Secure HttpOnly refresh cookie.
   Continue to refresh through `/auth/token`. The existing password,
   refresh and reauthentication request types are unchanged. Only `sign_in` finish accepts the optional
   [device object and binding](devices.md). Reuse the installation binding
   for the selected account across password and passkey login. Without a
   device the old client still gets a new Web installation. A confirmation returns only `proof` and
   `expires_in` (300 seconds). Spend the proof once with the same session
   and exact operation. It leaves authentication time and expiry unchanged.
5. Feature-detect the browser APIs above. If converting binary values
   manually, use unpadded base64url and preserve the original bytes. For
   creation use `getAuthenticatorData()`. On cancellation, abort the browser
   request and POST `purpose` and `challenge` to `/auth/passkeys/cancel` in
   the original context. The endpoint returns 204 even after expiration.
   Challenges expire after two minutes. Restart with fresh options on 403.
   On 401 obtain a valid session first. Wait for pending requests to expire
   on 429. Offer the existing login flow on 503.

## Device loss and recovery

GET `/users/me/passkeys` with Bearer for names, credential IDs, backup flags
and `last_used_at` in Unix seconds or null. Use another working passkey or
password with any required TOTP to obtain a `passkey_remove` proof targeted
to the lost credential ID. POST `{"id":"<credential ID>","proof":"<proof>"}`
to `/users/me/passkeys/remove` with Bearer. Expect 204 and a notification on
verified email. The signing key cannot authorize its own removal. Removing
the final credential therefore requires the working password path. Removal
also invalidates outstanding action proofs, including approvals from the
lost key. Revoke lost device sessions and trust separately. If the app is
lost too, use [TOTP recovery](mfa.md) or another registered passkey.

## Verification and limits

Auth uses [libfido2](https://developers.yubico.com/libfido2/Manuals/fido_assert_verify.html)
for authenticator data and signature verification. Registration uses
[WebAuthn registration data](https://www.w3.org/TR/webauthn-3/#sctn-accessing-credential-data)
with no manufacturer attestation. The server checks ceremony type, exact
origin, RP ID, challenge, user presence and verification. Assertions also
require the registered user handle and signature. Nonzero counters must
advance. Zero-only counters are accepted. A changed backup eligibility flag
is rejected. No hardware provenance or session-wide AAL2 claim follows.

PostgreSQL consumes each successful challenge atomically with the resulting
mutation, session or proof. Failed transactions roll back. New requests
clean expired rows in batches of 64. The pending limit is 64 per account or
per keyed client address for discoverable sign-in. Account deactivation,
deletion requests, password changes and TOTP recovery invalidate pending
account ceremonies. The same events move the earliest acceptable challenge
time on each credential, so a saved anonymous assertion cannot survive
suspension and reactivation.

Run `make test-debug` and `make test-release` with PostgreSQL for
`tests/functional/test_passkeys.py`, including concurrent replay, backup
state, owner isolation, expiry and live OpenAPI responses. Run Platform
`make test-auth-passkeys-e2e` with this Auth revision for a trusted HTTPS
browser ceremony and real Mailpit notifications.
