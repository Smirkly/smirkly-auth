WITH enrolled AS (
    DELETE FROM totp_enrollments
     WHERE user_id = $1::uuid AND verifier = $2 AND expires_at > clock_timestamp()
     RETURNING user_id, sealed_seed
), activated AS (
    INSERT INTO totp_factors(user_id, sealed_seed, last_step)
    SELECT user_id, sealed_seed, $3::bigint FROM enrolled
    ON CONFLICT(user_id) DO UPDATE
        SET sealed_seed = excluded.sealed_seed, last_step = excluded.last_step,
            activated_at = excluded.activated_at
    RETURNING user_id
)
INSERT INTO security_events(user_id, event_type)
SELECT user_id, $4 FROM activated RETURNING 1;
