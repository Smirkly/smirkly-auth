-- Only reserve the next message. Recheck the lease and challenge before SMTP.
-- A stale payload is scrubbed even when its next retry is in the future or
-- delivery has been paused. Never steal an unexpired lease.
WITH candidate AS (
    SELECT e.id, check_job.failure, coalesce(c.expires_at, v.expires_at, r.expires_at, alert.expires_at) AS expires_at
    FROM email_outbox e
    LEFT JOIN users u ON lower(u.email) = lower(e.to_email)
        AND u.deleted_at IS NULL
    LEFT JOIN deliverable_security_alerts alert ON alert.id = e.id
    LEFT JOIN email_verifications v ON e.template = 'verification_code'
        AND NOT u.is_email_verified AND v.user_id = u.id
        AND v.id::text = e.correlation_id AND v.used_at IS NULL
        AND v.expires_at > statement_timestamp() AND v.attempts < $4
    LEFT JOIN email_changes c ON e.template = 'verification_code'
        AND c.id::text = e.correlation_id AND c.email = e.to_email
        AND c.expires_at > statement_timestamp() AND c.attempts < $4
        AND u.id IS NULL
        AND EXISTS (SELECT FROM sessions s WHERE s.id = c.session_id AND s.revoked_at IS NULL
                    AND least(s.expires_at, s.absolute_expires_at) > statement_timestamp())
    LEFT JOIN password_resets r ON e.template = 'password_reset'
        AND r.user_id = u.id AND r.id::text = e.correlation_id
        AND r.used_at IS NULL
        AND r.expires_at > statement_timestamp() AND r.attempts < $5
    CROSS JOIN LATERAL (
        SELECT CASE
            WHEN e.attempts >= $3 THEN 'attempts_exhausted'
            WHEN c.id IS NULL AND v.id IS NULL AND r.id IS NULL AND alert.id IS NULL THEN 'challenge_inactive'
        END AS failure
    ) check_job
    WHERE e.status IN ('pending', 'processing')
      AND (e.locked_until IS NULL OR e.locked_until <= statement_timestamp())
      AND (check_job.failure IS NOT NULL OR ($1 AND e.next_attempt_at <= statement_timestamp()))
    ORDER BY e.next_attempt_at, e.created_at, e.id
    LIMIT 1 FOR UPDATE OF e SKIP LOCKED
)
UPDATE email_outbox e
SET status       = CASE WHEN c.failure IS NULL THEN 'processing' ELSE 'dead' END,
    payload      = CASE WHEN c.failure IS NULL THEN e.payload ELSE '{}'::jsonb END,
    locked_until = CASE WHEN c.failure IS NULL THEN statement_timestamp() + $2::integer * interval '1 second' END,
    lease_id     = CASE WHEN c.failure IS NULL THEN gen_random_uuid() END,
    attempts     = e.attempts + CASE WHEN c.failure IS NULL THEN 1 ELSE 0 END,
    updated_at   = statement_timestamp(),
    last_error   = c.failure
FROM candidate c
WHERE e.id = c.id
RETURNING e.id::text AS id, e.lease_id::text AS lease_id, e.to_email,
          e.template, e.payload, e.correlation_id, e.status, e.attempts, e.created_at,
          to_char(c.expires_at AT TIME ZONE 'UTC', 'YYYY-MM-DD HH24:MI:SS') AS expires_utc;
