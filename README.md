# smirkly-auth

Authentication service for Smirkly built with C++20 and userver.

The service handles registration, email verification, sign-in, token refresh,
sessions, password changes, and password recovery.

See [key rotation, incident recovery and operational checks](docs/rotation.md).

## API

| Method | Path | Description |
| --- | --- | --- |
| `POST` | `/api/v0/auth/sign-up` | Create an account |
| `POST` | `/api/v0/auth/email/verify` | Verify an email address |
| `POST` | `/api/v0/auth/email/resend-code` | Send a new verification code |
| `POST` | `/api/v0/auth/token` | Sign in, refresh or reauthenticate |
| `POST` | `/api/v0/auth/qr` | [Sign in on a new installation with approval from a second device](docs/qr.md) |
| `POST` | `/api/v0/auth/passkeys/options` | Start registration, sign-in or action confirmation |
| `POST` | `/api/v0/auth/passkeys/finish` | Complete one WebAuthn ceremony |
| `POST` | `/api/v0/auth/passkeys/cancel` | Cancel a pending ceremony |
| `GET` | `/api/v0/users/me/passkeys` | List named credentials and last use |
| `POST` | `/api/v0/users/me/passkeys/remove` | Remove a credential using another method |
| `POST` | `/api/v0/auth/logout` | Revoke the current session |
| `POST` | `/api/v0/auth/password/change` | Change the password and revoke existing sessions |
| `POST` | `/api/v0/auth/password/reset/request` | Request a password reset |
| `POST` | `/api/v0/auth/password/reset/confirm` | Confirm a password reset |
| `GET` | `/api/v0/users/me` | Return the authenticated user |
| `GET` | `/api/v0/users/me/devices` | List recent devices and live session families |
| `PATCH` | `/api/v0/users/me/devices/{device_id}` | Rename a device |
| `DELETE` | `/api/v0/users/me/devices/{device_id}/binding` | Forget an installation while preserving sessions |
| `DELETE` | `/api/v0/users/me/devices/{device_id}` | Forget the installation and revoke its sessions |
| `GET` | `/api/v0/users/me/security-events` | Page through the last 90 days of account security history |
| `GET` | `/api/v0/users/me/sessions` | List active sessions |
| `DELETE` | `/api/v0/users/me/sessions` | Revoke all sessions |
| `DELETE` | `/api/v0/users/me/sessions/others` | Revoke all other sessions |
| `DELETE` | `/api/v0/users/me/sessions/{session_id}` | Revoke one session |
| `GET` | `/.well-known/jwks.json` | Return public JWT signing keys |

### Signing in and renewing a session

Send a UTF-8 JSON object with `Content-Type: application/json` to
`POST /api/v0/auth/token`. The case-sensitive `type` selects the operation.

| Type | Additional JSON fields | Credentials |
| --- | --- | --- |
| `password` | `password`, exactly one of `username`, `email`, `phone`, and optional `device` | The credentials in the JSON body |
| `refresh_token` | None | The `refresh_token` cookie |
| `reauthentication` | `password` | Current Bearer token and password |

Clients opting into [account devices](docs/devices.md) store `device_binding`
separately for each account and return it only on a later password sign-in.
Existing clients continue to receive the original JSON and register a new
unknown device at each sign-in.

To refresh, send only `{"type":"refresh_token"}` in the JSON body and include
the current refresh cookie. If present, `Sec-Fetch-Site` must be `same-origin`.

Send `DELETE /api/v0/users/me/sessions/others` with the current Bearer token
and no body. A JSON body returns 400. A nonempty body with a missing or
unsupported Content-Type returns 415. Success returns 204 and preserves the
current session and cookie.

Sign-in starts a 30-day window. Refresh keeps the original deadline.
Reauthentication renews the window while the current session is active.
Keep a separate cookie jar and Bearer token for each client session.

A successful confirmation replaces this device's session ID and both tokens,
and starts a new 30-day window. If just the access token has expired, refresh
it first. After the absolute deadline, sign in again. Coordinate refresh and
reauthentication across tabs so they never race on the same session.

All three responses contain `session_id`, `authenticated_at` and
`absolute_expires_at` (Unix timestamps in seconds). The `tokens` object
contains `access_token`, `token_type` (`Bearer`) and `expires_in` (actual
access lifetime in seconds). Both the access token lifetime and the refresh
cookie's Max-Age are capped by the remaining window. Use the replacement
cookie from Set-Cookie on the next refresh. All three responses have
`Cache-Control: no-store` and `Pragma: no-cache`.

Send `Authorization: Bearer <access_token>` to protected routes. A missing
bearer credential gets a `401` with `WWW-Authenticate: Bearer`. An invalid,
expired or revoked token gets `WWW-Authenticate: Bearer error="invalid_token"`.
Invalid passwords and refresh tokens return `400` with specific error codes.
Failed password confirmation and sign-in share rate limits.

New accounts require an email address. Existing accounts without an email can
still sign in by username or phone, with password recovery unavailable.
A phone number is an optional login identifier. A user can sign in with an
unverified number and the password under the same email policy as other
identifiers. The phone remains unverified. v0 offers recovery by email only.

Registration, sign-in, email verification and password recovery trim outer
ASCII whitespace and lowercase the entire email address before lookup or
rate limiting. The normalized address must fit in 254 printable ASCII
characters with no spaces. A valid reset request returns 204 whether or
not the account exists. Rate-limited requests return 429.

For verification and recovery, each configured email, account and IP limit
applies separately to delivery and confirmation within the same window.
Migration `0016` separates these limits. Old rows lack a purpose
and count against both limits until the window expires. To return to combined limits after rolling back `0017`,
deploy the pre-`0016` binary and revert `0016`. This preserves attempts
and returns to combined limits. Existing v0 deployments must skip `0015`
when upgrading from that version.

For the API cutover, stop old auth instances before applying migration
`0015`, which revokes existing sessions and retains their records. Update
clients and chat's JWKS URL together. Clients sign in again. Chat instances using offline validation can
accept an issued JWT until expiry. See the [private Chat access contract](docs/chat-access.md)
for the rollout and 30-second revocation limit.
See the [OpenAPI contract](openapi/auth-v0.yaml) for all operations.

## Development

Initialize the Git submodules after cloning the repository:

```bash
git submodule update --init --recursive
```

For CLion with OpenBao, use the [OpenBao Dev Container](.devcontainer/README.md#clion-with-openbao)
and the shared **Auth (Dev Container)** run configuration. It starts its own
PostgreSQL, migrations, Mailpit and OpenBao Agent. This mode requires a
sibling `smirkly-platform` checkout and skips the local secret setup below.

### Standalone development

For a standalone devcontainer, create both runtime files before opening the project.
Existing installations should follow [the migration steps](#upgrading-an-existing-installation)
to preserve their keys and peppers.

```bash
cp configs/config_vars.docker.example.yaml configs/config_vars.docker.yaml
mkdir -p configs/secrets
install -m 600 configs/secdist.example.json configs/secrets/secdist.json
```

Development and production both require a userver secdist JSON file. The
`AUTH_SECDIST_PATH` setting in the YAML points to that file. Keep the local
copy under the ignored `configs/secrets/` directory. The example contains
development values only. Check that the database DSN matches your local
PostgreSQL instance.

Generate an RSA key pair for a new installation.

```bash
openssl genpkey -algorithm RSA -pkeyopt rsa_keygen_bits:2048 \
  -out configs/secrets/auth_jwt_private.pem
openssl rsa -in configs/secrets/auth_jwt_private.pem -pubout \
  -out configs/secrets/auth_jwt_public.pem
chmod 600 configs/secrets/auth_jwt_private.pem
```

To run without an IDE, use the dev profile from the repository root. On
Apple Silicon, include `docker-compose.linux-amd64.yml` in `COMPOSE_FILE`
alongside `docker-compose.yml` to select the pinned builder architecture.

```bash
docker compose --profile dev up --build --wait smirkly-auth-dev
curl -i http://localhost:8080/ping
docker compose --profile dev stop
```

The first build can take several minutes. Use
`docker compose --profile dev logs -f smirkly-auth-dev` to follow it.
The standalone image and CMake build volume are separate from the native IDE
workspace. Stop the standalone service before opening another mode on port 8080.

For a native IDE build, open `.devcontainer/devcontainer.json` with CLion Remote Development. The
devcontainer starts PostgreSQL and applies the migrations automatically.

Build and run the tests inside the devcontainer:

```bash
cmake --preset debug
cmake --build build-debug --parallel
ctest --test-dir build-debug --output-on-failure
```

Run the service:

```bash
./build-debug/smirkly-auth --config ./configs/static_config.yaml
```

The public API listens on port `8080`, the private monitor listener on `8081`,
and PostgreSQL on `5432`.

## Tokens and sessions

Access tokens are short-lived RS256 JWTs. Other Smirkly services verify them
with the public keys from `/.well-known/jwks.json`.

Sign-in, refresh and reauthentication issue opaque tokens made from 32 random bytes.
The client receives it only in the HttpOnly Secure `refresh_token` cookie.
PostgreSQL stores a unique HMAC-SHA256 digest. The session row supplies the
user, device, family and expiration time. Refresh replaces the session and
rotates the cookie. Reusing an unexpired, revoked token revokes the whole
family. Clients should send only one refresh request per session at a time.

For existing installations, apply migration `0013` and preserve the refresh
pepper. Existing JWT refresh cookies match their stored HMAC and rotate to
opaque cookies on first use while the session is active. Coordinate the
[switch across instances](docs/deployment.html#opaque-refresh) because older
binaries cannot redeem the new cookies.

Keep the two peppers independent. Changing `auth.refresh_token_pepper`
invalidates existing refresh tokens, installation bindings and outstanding password reset tokens.
Changing `auth.verification_code_pepper` invalidates active email verification
codes.

## Password policy

Registration, password changes and resets follow the single-factor password
guidance in [NIST SP 800-63B-4](https://pages.nist.gov/800-63-4/sp800-63b.html#passwords).
Use 15–256 Unicode code points after NFC normalization. The input is also capped
at 256 code points before normalization. Leading and trailing spaces matter.
There are no required character classes or scheduled password changes. ASCII
control characters and invalid UTF-8 are rejected. Install ICU development
headers (`libicu-dev` on Ubuntu) for local builds.

Existing Argon2id accounts can sign in by username or phone even without
email. v0 sends reset tokens to the address on the account even when it
is unverified. A password reset leaves the verification flag unchanged.
If sign-in requires verification, the user must still verify the address.
Before upgrading older
databases, [check for unsupported password formats](docs/auth-v0-review.md#reproducing-the-remaining-local-checks).
Sign-in and current password checks skip the new enrollment rules. If NFC
changes the input and the normalized credentials fail, verification also
tries the original bytes for pre-upgrade hashes.

New passwords are checked as whole values against a local, case-folded blocklist
and predictable variants of the username and service name. No password is sent
to a third party. The bundled snapshot is static.
Auth maintainers own updates. Before each release review the Django snapshot
and changelog, verify the upstream release and checksum independently, and
record the source tag, digest and license review in the update PR. Rebuild
the digests and run the password policy tests before merging. For the current
snapshot, download the
[Django 5.2.1 common password list](https://github.com/django/django/blob/5.2.1/django/contrib/auth/common-passwords.txt.gz)
and run `python3 scripts/update_password_blocklist.py common-passwords.txt.gz`.
The generator checks the pinned digest and keeps entries of 15 or more code
points. See the [Django license](third_party/django/LICENSE).

Passwords are hashed with Argon2id. Authentication and recovery flows use shared
PostgreSQL rate limits, and password-reset requests do not reveal whether an
email address is registered.

Argon2id runs on a dedicated `password-hashing-task-processor`, so its blocking
CPU and memory work does not occupy request-processing threads. The default
configuration uses two hashing workers and the OWASP baseline work factors
`m=19456`, `t=2`, and `p=1`. Tune these values against production-class
hardware with the `smirkly-auth_benchmark` Release target before deployment.

Email verification codes are protected with a separate user-scoped
HMAC-SHA256 key. Password hashing and verification-code hashing therefore have
independent algorithms, resource costs, and secret-rotation boundaries.

## Email delivery

Sign-up, resend and password recovery enqueue mail in the transaction that
creates the challenge. The email language follows the highest-weight supported
`Accept-Language` preference (English or Russian, including regional variants).
English is the fallback. Each message includes the expiry time in UTC.

The worker reserves one message immediately before delivery, up to `batch_size`
per poll. Its lease lasts at least the SMTP timeout rounded up plus one second.
After reserving the message, it checks lease ownership, delivery settings,
the recipient, challenge ID, expiry and attempt limit again before SMTP.
A pause at that point releases the reservation and refunds the attempt.
It clears the payload on success, permanent failure, exhaustion or invalidation.
The dynamic `processing_enabled: false` setting pauses sends but continues
scrubbing inactive payloads. Keep a worker running for this cleanup.

Temporary SMTP failures and lost acknowledgements trigger backoff. If SMTP
acknowledged delivery but recording the result failed, the job retains its
lease until recovery. Either path may deliver the same message twice. A superseded code is invalid even if mail arrives late.

During upgrade, stop old workers before starting new ones. Earlier verification
jobs used a user ID as `correlation_id` and cannot identify the original code.
The worker discards these jobs as `challenge_inactive`. Affected users can
request another code. Existing reset jobs already identify the reset request.

Set the SMTP host, port, TLS mode, username and sender in the runtime YAML.
Set `auth.smtp_password` in the local secdist file when testing delivery.

## MFA and action confirmation

[Roll out migration 0018 and provision the TOTP key](docs/mfa.md) before
enabling app enrollment. The client guide covers action confirmation,
replacement and recovery codes, trust and sign-in compatibility.
Do not run a pre-MFA Auth binary against accounts with enrolled factors.

[Deploy passkeys and update browser clients](docs/passkeys.md) after applying
migration 0019. Production enrollment and sign-in require a configured
HTTPS origin. Existing password clients can continue using the token API.

Apply 0020 for [QR sign-in](docs/qr.md), then 0021 for
[account changes](docs/account.md). Drain all older Auth servers and mail
workers before 0021. Apply 0022 for security history and 0023 for pending
request budgets. Readiness requires version 23
even when clients still use password sign-in.

## Local OpenBao integration

Use the [platform stack](https://github.com/Smirkly/smirkly-platform) with
OpenBao Agent and a secdist-aware auth configuration. From the platform
checkout, run `make test-auth-e2e` to exercise the API, PostgreSQL and SMTP
with the generated credentials. Use the same key pair and peppers when
upgrading a stack with existing sessions.

## Production

Start with `configs/config_vars.prod.example.yaml`. The standalone Compose
profile mounts `SMIRKLY_SECRETS_PATH` read-only at `/app/configs/secrets`.
Set `AUTH_SECDIST_PATH` to `/app/configs/secrets/secdist.json` and configure
`AUTH_JWT_PRIVATE_KEY_PATH` and `AUTH_JWT_PUBLIC_KEY_PATH` for the matching
PEM files.

With OpenBao Agent, mount the rendered `secdist.json` and
`jwt_private_key.pem` read-only at `/run/secrets/smirkly-auth`. Point the
secdist and private key settings at those files and supply the matching public
PEM separately. Make all three files readable by UID `10001`. Only the agent
needs OpenBao credentials. Keep secrets out of Git and the image.

The monitor listener and `/service/*` handlers are operational endpoints and
must not be exposed to the public internet. Runtime rate limits and outbox
policy are provided through userver dynamic config.

## Upgrading an existing installation

Before applying [migration 0014](docs/deployment.html#authentication-window),
stop all old auth processes. The new session columns are mandatory and have
no defaults. Existing sessions inherit a deadline 30 days after the earliest
recorded sign-in in their family. Older sessions require a fresh sign-in.

Stop older outbox workers before applying migration `0017`. Start the new
workers and HTTP servers together. Review [client rollout and rollback](docs/devices.md)
before enabling installation recognition.

### Migrating legacy secrets to secdist

1. Prepare `secdist.json` using [the example](configs/secdist.example.json).
   Copy the existing values exactly, including both peppers.

   | Previous YAML setting | JSON field |
   | --- | --- |
   | `AUTH_REFRESH_TOKEN_PEPPER` | `auth.refresh_token_pepper` |
   | `AUTH_VERIFICATION_CODE_PEPPER` | `auth.verification_code_pepper` |
   | `AUTH_SMTP_APP_PASSWORD` | `auth.smtp_password` |
   | `postgres-dbconnection` | `postgresql_settings.databases.smirkly_auth[0].hosts[0]` |

2. Keep `shard_number` at `0` for this database. Supply `MIGRATE_DATABASE_URL`
   separately to the migration job for the same database.
3. Set `AUTH_SECDIST_PATH` in the runtime YAML and remove the four old settings.
   Keep the existing JWT key pair and key ID. Check both PEM paths inside the
   service container.
4. Make the files available before startup and restart all instances together.
   The service reads credentials at startup. Updating the files alone does not
   reload them. Verify readiness, refresh an existing test session and check
   email delivery.

### Account management

[Changing sign-in identifiers, confirming email and suspending an account](docs/account.md)
requires migration 0021 and clients that support action proofs and explicit return.
