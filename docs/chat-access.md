# Chat access checks

Deploy Auth first. Legacy Chat instances validate JWTs offline and can accept a
revoked credential until its original expiry (normally up to 900 seconds).
The 30-second limit applies only once every Chat instance uses this check.
Keep Auth's public v0 operations, JWT claims and refresh cookies unchanged.
Rolling back Chat restores that legacy window. Rolling back Auth first prevents
updated Chat instances from authorizing access.

## Private HTTP contract

Chat sends an empty `POST /internal/v1/chat/access` to Auth's monitor listener
(default port 8081), with the original access JWT in `Authorization: Bearer <JWT>`.
The Bearer authenticates the user. It does not identify a service. Restrict
monitor access to trusted peers and isolate this route from public ingress.
Protect transport outside an isolated local deployment. Never send refresh
cookies, include credentials in a URL, log headers, forward redirects or store
the JWT in an event. Disable live request inspection on this listener.

| Status | Meaning |
| --- | --- |
| 204 | The JWT still grants Chat access. |
| 401 | Missing or invalid JWT, expired access, inactive family or unavailable account. |
| 400 | Unexpected body or query parameters. |
| 503 | Auth cannot determine status. |

Replies carry no body, cookie or identity data and specify `Cache-Control: no-store`.
Only 204 grants access. Treat connection failures, timeouts and unexpected
responses as unavailable. Do not retry a rejected credential indefinitely.

## Freshness and scope

Each Chat instance validates JWTs locally and checks Auth before admitting
a connection, including after a restart. For existing sockets, check again
before 30 seconds from the **start** of the last successful request, measured
with a monotonic clock. Ignore stale responses. Stop access on denial and
suspend commands and live delivery when a recheck fails. Discard queued
events, report `chat.access_unavailable` for commands and retry the check
after one second. A new 204 restores access on the same connection. Never
extend access past JWT expiry. Expiry closes the socket with code 1008,
revocation with 4401.

Auth reads one primary database snapshot, beginning at the verified subject
and session ID. It follows replacements within that account and token family.
Refresh and password reauthentication preserve access for a still-live JWT
until its original expiry. The public Auth API continues to require the
current session ID. Checks do not touch activity timestamps or extend a session.

Logout, session or device revocation, password change or reset, and refresh
reuse revoke the active family member in the existing write transaction.
That also denies its ancestors. A missing, deleted or expired record fails
closed. A separate sign-in has its own family. Repeated checks read current
state and need no event ordering, replay or deduplication. No new schema or
background delivery process is required.

Verify the bound on two Chat instances with open sockets and reconnects.
Exercise rotation, revocation, unrelated sessions, outage and restart.
On each instance verify that a revoked socket cannot send or receive
messages and that an authorized peer continues to exchange messages.
After an outage, verify recovery on the original authorized socket.
