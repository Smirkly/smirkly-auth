# Auth v0 review register

The IDs follow the original review index in [the lifecycle specification][61].
This is the Stage A evidence record for [#64][64]. Relative links point to
the sources and regression cases on this branch. The baseline was [v0 PR
#60](https://github.com/Smirkly/smirkly-auth/pull/60). Its CI results do
not establish acceptance of these changes.

**Reproduces** means the finding is visible in the current implementation.
**Superseded** means the original premise has changed. **Deferred** keeps
the linked ticket open for the indicated evidence or design decision.
**Closed** requires current acceptance evidence. A link to a test describes
what it exercises, without implying a passing run.

## Checks on this change

- The [readiness query][health] was run against the up migrations in
  disposable PGlite. Before the fix its schema predicate first succeeded on
  0011. It now fails through 0015 and succeeds on 0016. Hiding each of the
  six objects in [the regression cases][ht] made it fail both with and
  without a migration marker. This covers the SQL predicate only. The C++
  translation unit compiled with Debug flags.
- All three [development configuration tests][compose] passed with the
  Platform Compose fixture. They resolve configuration without starting
  daemons or checking file access as the runtime UID.
- Python compilation, shell syntax and changed C++ formatting were checked.
  Every SQL glob matched and together they covered all Auth SQL sources.
  A deliberately failing CTest stand-in ran once on a terminal and once
  without a terminal, with Make failing in both runs. The previous terminal
  path ran it twice.
- Full Debug and Release, userver HTTP tests, PostgreSQL migration round
  trip, native Dev Container starts, image checks, SMTP and Platform HTTPS
  scenarios require separate run records. The review environment lacked
  the userver pytest plugin and Docker daemon access. Record later runs
  against their exact Auth, Platform and Chat revisions in [#64][64].

## Startup, accounts and sessions

| ID | Status | Evidence, decision and remaining check |
|---|---|---|
| A01 | Deferred [#64][64] | [Secdist startup cases](../tests/functional/test_secdist.py) cover missing settings. Start both local-file and OpenBao Dev Containers, verify readiness and rejection of missing secrets in each. |
| A02 | Deferred [#64][64] | [Readiness][health] now requires 0016 and checks the sign-up table, session window, lease and purpose columns. Run the [monitor tests][ht] for 503 on missing objects, empty, behind or dirty metadata and 200 after repair. |
| A03 | Deferred [#64][64] | [Existing-password checks](../src/auth/application/validation/password_validator.cpp) retain original UTF-8 bytes for pre-NFC Argon2id. Run [upgrade and restart][image] with a phone-only v0 account. Older bcrypt formats require the migration decision below. |
| A04 | Deferred [#62][62] | [Two-device change][race] queues both writers behind one account lock. Verify one success, one rejection and only the winning password works. |
| A05 | Deferred [#62][62] | [Sign-in](../src/auth/application/services/authentication_service.cpp) rechecks credentials under lock. Run [both orderings][race] against change and reset, including invalidation of any earlier cookie. |
| A06 | Deferred [#62][62] | [Password writes](../src/auth/application/services/password_service.cpp) retire reset links. Exercise [change versus reset][race] and retry after a failed revocation. |
| A07 | Deferred [#62][62] | [Family revocation tests][sessions] cover a rotating descendant and revocation by ancestor. Check that the replacement cookie fails and unrelated accounts remain usable. |
| A08 | Deferred [#62][62] | [Race tests][race] queue rotation before and after revoke-all and revoke-others. Verify replacement of the caller aborts revoke-others without collateral revocation. |
| A09 | Deferred [#61][61] | [Refresh rules](security.html) require coordination across tabs. [Replay cases][sessions] cover the server. Verify a real client serializes refresh and reauthentication after a lost response. |
| A10 | Deferred [#62][62] | Check Set-Cookie on [logout and current-family deletion][sessions], [other sessions](../tests/functional/test_other_sessions.py) and failed revocation. Confirm browser cookie removal via Platform HTTPS. |

## Identity and mail

| ID | Status | Evidence, decision and remaining check |
|---|---|---|
| A11 | Deferred [#65][65] | [Phone login][identity] retains an unverified identifier. Check email policy and the response flag. Phone ownership and recovery require a separate Stage D contract. |
| A12 | Deferred [#65][65] | Run [one address with case and whitespace variants][identity] across registration, resend, verification, login and reset. |
| A13 | Deferred [#65][65] | [Attempt purposes](../migrations/0016_email_attempt_purpose.up.sql) separate delivery and confirmation. Verify [reset confirmation](../tests/functional/test_password_reset.py) after delivery reaches its limit, including old rows without purpose. |
| A14 | Deferred [#65][65] | [Identity cases][identity] hold a verification row until expiry. Check stale state after resend and rejection without verifying the account. |
| A15 | Deferred [#65][65] | Run [invalid request cases](../tests/functional/test_auth_error_contracts.py) for malformed JSON, wrong types and stable 4xx responses before session access. |
| A16 | Deferred [#65][65] | Compare [v0 schemas](../openapi/auth-v0.yaml) with [boundary cases][identity] and actual HTTP responses. Check normalization separately from JSON shape. |
| A17 | Deferred [#65][65] | [Password cases](../tests/functional/test_password_policy.py) exercise Unicode length, NFC and whitespace. Verify legacy login and the [pinned blocklist source](../scripts/update_password_blocklist.py). |
| A18 | Deferred [#65][65] | [Token contract](../tests/functional/test_token_contract.py) covers the unified endpoint. Run all three grant types, media and shape precedence, Bearer challenge and credential errors. |
| A19 | Deferred [#66][66] | [Worker cases][worker] exercise exhausted leases. Verify terminal state, cleared payload and no extra attempt after restart. |
| A20 | Deferred [#66][66] | [Claim query](../sql/auth/read/email_outbox/email_outbox_claim_next.sql) and [slow SMTP cases][worker] cover claim timing. Verify a second worker can progress and an old lease cannot overwrite the result. |
| A21 | Deferred [#66][66] | [Superseded codes][worker] cover cancellation during backoff. Verify expired and replaced codes fail even if SMTP already accepted a message. |
| A22 | Deferred [#66][66] | [Queue processor](../src/auth/infrastructure/workers/email_outbox_processor.cpp) needs readable content before sending. Verify scrubbing on every terminal path and measure retention while workers are stopped. |
| A23 | Deferred [#66][66] | [Failed persistence after SMTP success][worker] should retain the lease for recovery. Check persistence metrics separately from transport outcomes. |
| A24 | Deferred [#66][66] | Exercise [SMTP reply cases][worker] and [transport handling](../src/auth/infrastructure/messaging/smtp/curl_smtp_client.cpp) for temporary failure, permanent rejection and lost acknowledgement. Duplicate delivery remains possible. |
| A25 | Deferred [#66][66] | Inspect received [SMTP messages][worker] for Russian, English and unsupported languages falling back to English. Repeat with Mailpit. |

## Storage and service boundaries

| ID | Status | Evidence, decision and remaining check |
|---|---|---|
| A26 | Reproduces [#63][63] | [Rotation](../src/auth/application/services/authentication_service.cpp) creates session history. In Stage B, compare [listing](../sql/auth/read/sessions/sessions_select_active_by_user_id.sql) and revocation plans on long-lived families before adding indexes. Repeat rotation, listing and revocation on a long family and verify replay detection still works. |
| A27 | Deferred [#63][63] | [Retention](operations.html) is [count-only](../scripts/retention.sql). Run [repeatability cases](../tests/functional/test_retention.py) and review windows on a copy before authorizing deletes. |
| A28 | Reproduces [#61][61] | [Device creation](../src/auth/application/factories/device_factory.cpp) still creates an unnamed Web device. Stage B needs stable installation identity tested across login, rotation and multiple accounts. |
| A29 | Reproduces [#61][61] | [Access checks](../src/auth/application/services/authentication_service.cpp) and [profile lookup](../src/auth/application/services/identity_service.cpp) both fetch the user. [Listing](../sql/auth/read/sessions/sessions_select_active_by_user_id.sql) reads refresh hashes. In Stage B, measure queries for a profile read and narrow the session list projection. Verify the profile and session responses still match v0, exclude hashes and respect account ownership. |
| A30 | Deferred [#61][61] | [Dedicated hashing workers](../src/auth/infrastructure/security/password/task_processor_password_hasher.cpp) isolate CPU work. Measure queue wait, memory and saturation under concurrent HTTP traffic before setting admission limits. |
| A31 | Deferred [#61][61] | Compare [issuer settings](../src/auth/config/auth_security_config.cpp) with Chat validation on paired revisions. Check audience, issuer, key ID and token lifetime at the first cold handshake. |
| A32 | Reproduces [#61][61] | [JWT provider](../src/auth/infrastructure/security/jwt/jwt_cpp_token_provider.cpp) still publishes a single signing key. Stage G must test overlap and emergency retirement against warm and cold Chat instances. Opaque refresh uses its own pepper. |
| A33 | Deferred [#64][64] | [Transaction cast](../src/auth/infrastructure/postgres/transactions/pg_tx_cast.hpp) now uses the same checked conversion in both builds. Run [RejectsForeignTransaction](../tests/unit/infrastructure/postgres/pg_tx_cast_test.cpp) in Debug and Release. |
| A34 | Reproduces [#61][61] | [Token DTO](../src/auth/api/v0/dto/tokens_response.hpp) exposes only access data. [Mapping](../src/auth/infrastructure/postgres/mappers/session_mapper.cpp) still copies hashes and snapshots activity. In Stage B, remove unnecessary hash copies from session listings and check expiry at use. Exercise a session expiring between lookup and use, then verify both the protected request and the session list exclude it. |
| A35 | Superseded [#61][61] | [Central error mapping](../src/auth/api/v0/utils/auth_error_mapper.cpp), [cookie handling](../src/auth/api/v0/auth/refresh_cookie.cpp) and [email validation](../src/auth/application/validation/email_validator.hpp) replace earlier duplicated paths. Keep DTOs and adapters. Review future changes against [contract tests](../tests/functional/test_token_contract.py). |

## Build and operations

| ID | Status | Evidence, decision and remaining check |
|---|---|---|
| A36 | Deferred [#64][64] | [Builder inputs](../Dockerfile) are explicit and [context rules](../.dockerignore) allow only the production static config under configs. Run the [synthetic marker and image checks][image] with BuildKit. |
| A37 | Deferred [#66][66] | [Outbox tests][worker] launch the service worker with a controlled SMTP endpoint. Confirm delivery, lease loss, acknowledgement loss and restart on PostgreSQL. |
| A38 | Deferred [#64][64] | [Failed registration](../tests/functional/test_sign_up_basic.py) retries the same account after a rejected enqueue. [Password cases][race] retry after a rejected revocation. Both require real database transactions. |
| A39 | Deferred [#64][64] | [CI](../.github/workflows/ci.yml) runs the [production smoke test][image] after checking image ownership. Confirm private readiness and legacy sign-in after upgrade and restart. Remote dynamic config and Platform interoperability remain separate checks. |
| A40 | Deferred [#64][64] | [Compose tests][compose] passed for distinct builds and OpenBao mount wiring. Verify actual UID access, rebuild failure behavior and startup on native Linux in both modes. |
| A41 | Reproduces [#61][61] | [Metrics](../src/auth/infrastructure/observability/userver_email_outbox_metrics.cpp) cover processing time. Stage G should measure oldest ready job age, last successful poll and enqueue-to-acceptance latency during a worker pause. |
| A42 | Deferred [#64][64] | [SQL sources](../CMakeLists.txt), [single test invocation](../Makefile), [setup](../scripts/setup_testsuite_venv.sh) and [build instructions](deployment.html) were aligned. Run both presets from a clean checkout with the pinned cpp-jwt submodule and verify Chat interoperability. |

## Reproducing the remaining local checks

Use a clean checkout with submodules initialized. Run the tests as a non-root
user. The image check requires Docker with BuildKit, Python 3 and OpenSSL.

```sh
make test-debug
make test-release
docker build --target prod --tag smirkly-auth:review .
bash tests/image/test_production.sh smirkly-auth:review
```

The smoke test creates a disposable PostgreSQL instance and applies the v0
baseline once before inserting a synthetic Argon2id account. It upgrades to
the current version, checks private readiness and public isolation, then
signs in by username and phone before and after restart. It disables remote
Dynamic Config updates and uses test-only secrets. Never rerun migration
0015 on a database that has already completed the v0 cutover.

Before a real upgrade, inventory password formats by aggregate count only
on an approved copy. The [verifier](../src/auth/infrastructure/security/password/argon2id_password_hasher.cpp)
supports Argon2id. If bcrypt or unknown formats remain, stop rollout until
the affected users have a tested recovery or migration path. Email recovery
requires a stored address. In v0 an [unverified address can receive a
reset token][worker]. Using it leaves the verification flag unchanged.
Preserve both peppers
and follow the [deployment guide](deployment.html).

[61]: https://github.com/Smirkly/smirkly-auth/issues/61
[62]: https://github.com/Smirkly/smirkly-auth/issues/62
[63]: https://github.com/Smirkly/smirkly-auth/issues/63
[64]: https://github.com/Smirkly/smirkly-auth/issues/64
[65]: https://github.com/Smirkly/smirkly-auth/issues/65
[66]: https://github.com/Smirkly/smirkly-auth/issues/66
[compose]: ../tests/compose/test_devcontainer.py
[health]: ../src/auth/api/health/readiness_handler.cpp
[ht]: ../tests/functional/test_health.py
[identity]: ../tests/functional/test_email_identity.py
[image]: ../tests/image/test_production.sh
[race]: ../tests/functional/test_session_races.py
[sessions]: ../tests/functional/test_auth_context_sessions.py
[worker]: ../tests/functional/test_email_outbox_robustness.py
