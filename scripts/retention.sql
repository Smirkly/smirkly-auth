-- Read-only candidate counts. See docs/operations.html for the required windows.
WITH windows AS (
    SELECT current_setting('auth.sign_up_seconds')::integer AS sign_up,
           current_setting('auth.sign_in_seconds')::integer AS sign_in,
           current_setting('auth.verification_seconds')::integer AS verification,
           current_setting('auth.reset_seconds')::integer AS reset
), finished_families AS (
    SELECT count(*) AS members
    FROM sessions
    GROUP BY user_id, token_family_id
    HAVING max(greatest(expires_at, absolute_expires_at, revoked_at)) < now() - interval '720 hours'
)
SELECT
    (SELECT count(*) FROM sign_up_attempts
     WHERE attempted_at < now() - interval '24 hours' - make_interval(secs => w.sign_up))
        AS sign_up_attempts,
    (SELECT count(*) FROM sign_in_attempts
     WHERE attempted_at < now() - interval '24 hours' - make_interval(secs => w.sign_in))
        AS sign_in_attempts,
    (SELECT count(*) FROM email_verification_attempts
     WHERE attempted_at < now() - interval '24 hours' - make_interval(secs => w.verification))
        AS email_verification_attempts,
    (SELECT count(*) FROM password_reset_attempts
     WHERE attempted_at < now() - interval '24 hours' - make_interval(secs => w.reset))
        AS password_reset_attempts,
    (SELECT count(*) FROM email_verifications
     WHERE coalesce(used_at, expires_at) < now() - interval '168 hours')
        AS email_verifications,
    (SELECT count(*) FROM password_resets
     WHERE coalesce(used_at, expires_at) < now() - interval '168 hours')
        AS password_resets,
    (SELECT count(*) FROM email_outbox
     WHERE status IN ('sent', 'dead') AND updated_at < now() - interval '168 hours')
        AS email_outbox,
    (SELECT count(*) FROM finished_families) AS session_families,
    (SELECT coalesce(sum(members), 0)::bigint FROM finished_families) AS sessions,
    (SELECT count(*) FROM devices d
     WHERE greatest(d.created_at, d.last_seen_at) < now() - interval '2160 hours'
       AND NOT EXISTS (SELECT 1 FROM sessions s WHERE s.device_id = d.id))
        AS devices,    (SELECT count(*) FROM security_events WHERE occurred_at < now() - interval '2160 hours')        AS security_events
FROM windows AS w
WHERE least(w.sign_up, w.sign_in, w.verification, w.reset) > 0;
