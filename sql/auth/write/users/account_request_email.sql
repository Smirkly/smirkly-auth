WITH pending AS (
    INSERT INTO email_changes(user_id, session_id, id, email, code_hash, expires_at)
    SELECT $1::uuid, $2::uuid, $3::uuid, $4, $5, clock_timestamp() + $6::integer * interval '1 second'
    WHERE NOT EXISTS (SELECT FROM users WHERE lower(email) = $4 AND deleted_at IS NULL)
    ON CONFLICT (user_id) DO UPDATE
    SET session_id = excluded.session_id, id = excluded.id, email = excluded.email,
        code_hash = excluded.code_hash, attempts = 0, expires_at = excluded.expires_at
    RETURNING user_id
)
INSERT INTO security_events(user_id, event_type)
SELECT user_id, 'email_change_requested' FROM pending RETURNING user_id;
