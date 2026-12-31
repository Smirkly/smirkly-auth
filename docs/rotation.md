# Auth key rotation and recovery

Auth reads the configured secdist JSON and the signing PEM once during startup.
Keep the standalone file provider or the OpenBao Agent provider. Both support
the same optional `auth.rotation` object. Existing deployments can omit it.
No migration, token format change or replay of migration 0015 is involved.

## Public keys and the active signer

When `auth.rotation.jwt` is absent, the configured public PEM path and key ID
still apply. When present it requires `kid`, `public_key` (RSA public PEM) and
`verify` (an array containing zero to three other objects with `kid` and
`public_key`). The private PEM always comes from the configured private key
file. Only the active pair can sign. IDs use 1–80 ASCII letters, digits,
periods, underscores or hyphens. Use a fresh ID for every new pair. Duplicate
IDs, duplicate public keys, an invalid PEM or mismatched signing keys block
startup. Never put a private key in the verification set.

1. Prepare a new pair in the secret store. Publish the next public key under
   `verify` while keeping the old signer. Keep one coherent revision per
   instance. Require both Agent templates to match that revision. File
   existence alone cannot prove this. Drain, restart and check each Auth
   replica at its private `/health/ready` and public `/.well-known/jwks.json`.
   Confirm both IDs on each replica and an old-token handshake on cold and
   warm Chat. Allow at least the maximum consumer cache TTL (300 s locally)
   plus measured distribution delay before switching.
2. Exchange the active and verification entries and switch the private PEM in
   the same KV revision. Repeat the checks, including old and new Bearer
   requests and WebSockets. The signing ID comes from the JWT header, never
   the order of the JWKS array. Record the last time any replica signed with
   the old key.
3. Keep the old public entry until the longest access TTL issued by those
   replicas (900 s locally) plus maximum propagation delay and clock skew
   after the last old signature. Verify a fresh token before removing the
   old entry. Restart, probe each replica, then retire superseded keys
   according to the store's destruction and backup policy.

Before retirement, rollback can restore the old signer while retaining the
new public entry for the entire same window. A rollback must retain both
pepper versions too. Never roll back to a known compromised key.

## Peppers

Each purpose has one active secret for writes and up to one earlier secret for
reads. Fields beginning with `rotation.` are nested under `auth.rotation`.
The original refresh and verification fields remain required under `auth`.

| Purpose | Active | Earlier read-only version | Earliest planned removal after final old write |
| --- | --- | --- | --- |
| Refresh | `refresh_token_pepper` | `rotation.previous_refresh_token_pepper` | 30 days plus skew for the default absolute session window. Include all unexpired replay ancestors. |
| Password reset | `rotation.reset_token_pepper` | `rotation.previous_reset_token_pepper` | Longest previously issued reset lifetime (900 s by default) plus skew. |
| Email verification | `verification_code_pepper` | `rotation.previous_verification_code_pepper` | Longest previously issued code lifetime (900 s by default) plus skew. |
| Installation | `rotation.binding_pepper` | `rotation.previous_binding_pepper` | After the legacy bindings have migrated or operators accept that dormant devices will require a new binding. |

Reset and binding default to the active refresh pepper for v0 compatibility.
On the first planned split, put the original refresh secret into the previous
slots for reset and binding. Configure independent new active values. Existing
binding verifiers are upgraded transactionally on the next recognized login.
For a rolling switch, first deploy the candidate in the secondary slot on
every replica while keeping the old writer. Then exchange the slots. Drain
all old writers before starting the timer. Delay another rotation of the
same purpose until the previous slot is free. Increases in old TTLs,
distribution time and clock skew extend the window. Removing the earlier
secret from all instances ends compatibility. A stale OpenBao version, local
seed, old filesystem render or backup must never silently reintroduce it.

## Emergency cutoff

Take old Auth replicas out of traffic, stop signing and remove the affected
verification entries on every path including rollback configurations. Start
a known-good revision with new secrets. Use private health checks and old
and new canaries before admitting traffic. No overlap for compromised keys.

A removed JWT fails Auth immediately on that revision. Chat also checks
the Bearer with Auth on handshake and periodically for active sockets.
Measure the 30 s ceiling from withdrawal of the last accepting Auth replica.
If the check is unavailable, Chat suspends delivery until revalidated. A
stale JWKS cache alone cannot restore access. Restart or purge independent
offline verifiers separately. With an unaffected refresh credential the
client can obtain a new JWT. For suspected refresh credential compromise,
revoke affected live families in addition to withdrawing the pepper. Require
password login for those families. For compromised reset or verification
secrets, cancel outstanding challenges and their pending deliveries before
reopening requests. Require a fresh link or code. Forget affected installation
bindings, revoke related trust and notify owners. Replacing a pepper by itself
does not revoke a live JWT or a session already renewed with a different secret.

## Incident checks

* PostgreSQL failure should leave liveness available and readiness degraded.
  Restore the primary, verify schema and migration state and test a fresh
  login. Never replay a historical mass-revocation migration.
* With no dynamic policy source or valid snapshot, keep the instance out of
  service. Restore the source or a verified recent cache. Readiness reports
  readability of the current typed snapshot, not freshness of the source.
* If OpenBao or Agent is down, healthy instances keep their in-memory values.
  Freeze rollouts. Restore KV access, AppRole permissions and matching
  templates before restarting. With a bad key pair keep the last known
  good replica while correcting the revision unless compromised.
* Check `auth.email-outbox.last-poll-unixtime` before using
  `oldest-ready-seconds`. A stale sample can mean a stalled worker. The
  age excludes active leases and jobs still in backoff. The
  `enqueue-to-acceptance-seconds` histogram includes retry wait. Inspect
  `deliveries.total` by result and `errors.total` by stage. Recover SMTP
  and let expired leases be reclaimed. Never dump a message body or send
  an old payload by hand.
* Run the [read-only retention report](operations.html#retention) on a copy
  with the effective windows. Record duration and candidate counts per fixed
  table. A failed report has no result. Deletion remains disabled.
* Restore backups offline, with workers and ingress stopped. Quarantine
  restored session families, bindings, challenges and pending mail.
  Reconcile account, password, MFA, trust and revocation changes against
  authoritative post-backup records. Keep unreconciled accounts blocked.
  Reapply retired-key exclusions, verify the migration version and probe
  saved clients and a newly authorized login before cutover. Keep the
  previous database isolated for investigation.

Run `make test-debug`, `make test-release` and Platform's
`make test-auth-ops-e2e` with compatible revisions. The rehearsal is local
only. Public rollout needs separate TLS, operator permissions, durable
storage, auditing, failover and OpenBao backup/restore review.


## Pending request budgets

Apply 0023 before rollout. During a planned overlap supply both
`previous_binding_pepper` for QR and `previous_refresh_token_pepper` for
passkey sign-in. Each new writer locks and counts both address HMACs,
then saves both on the same row. The old writer sees the original bucket.
Retain overlap for at least two minutes after draining the last old writer
and observe the longer credential windows above. New-only writers will
still see the second bucket until expiry. Drain requests for two minutes
before dropping either alias column on a downgrade.
