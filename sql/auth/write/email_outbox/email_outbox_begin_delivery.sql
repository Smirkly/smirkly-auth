-- A committed claim may already be obsolete. Renew only our live lease,
-- without holding database locks across SMTP. A pause refunds the attempt.
WITH decision AS (
    SELECT e.id,
           CASE
               WHEN e.attempts > $5 THEN 'attempts_exhausted'
               WHEN v.id IS NULL AND r.id IS NULL AND event.id IS NULL THEN 'challenge_inactive'
               WHEN NOT $3::boolean THEN 'paused'
           END AS failure
    FROM email_outbox e
    LEFT JOIN users u ON lower(u.email) = lower(e.to_email) AND u.deleted_at IS NULL
    LEFT JOIN security_events event ON e.template = 'security_alert' AND u.is_email_verified
        AND event.id = e.security_event_id AND event.user_id = u.id
        AND event.occurred_at >= statement_timestamp() - interval '2160 hours'
    LEFT JOIN email_verifications v ON e.template = 'verification_code'
        AND NOT u.is_email_verified AND v.user_id = u.id
        AND v.id::text = e.correlation_id AND v.used_at IS NULL
        AND v.expires_at > clock_timestamp() AND v.attempts < $6
    LEFT JOIN password_resets r ON e.template = 'password_reset'
        AND r.user_id = u.id AND r.id::text = e.correlation_id
        AND r.used_at IS NULL
        AND r.expires_at > clock_timestamp() AND r.attempts < $7
    WHERE e.id = $1::uuid AND e.lease_id = $2::uuid
      AND e.status = 'processing' AND e.locked_until > clock_timestamp()
    FOR UPDATE OF e SKIP LOCKED
)
UPDATE email_outbox e
SET status = CASE WHEN d.failure IS NULL THEN 'processing'
                  WHEN d.failure = 'paused' THEN 'pending'
                  ELSE 'dead' END,
    payload = CASE WHEN d.failure IS NULL OR d.failure = 'paused'
                   THEN e.payload ELSE '{}'::jsonb END,
    locked_until = CASE WHEN d.failure IS NULL THEN clock_timestamp() + $4::integer * interval '1 second' END,
    lease_id = CASE WHEN d.failure IS NULL THEN e.lease_id END,
    attempts = e.attempts - CASE WHEN d.failure = 'paused' THEN 1 ELSE 0 END,
    updated_at = clock_timestamp(),
    last_error = nullif(d.failure, 'paused')
FROM decision d
WHERE e.id = d.id
RETURNING e.status;
