WITH added AS (
    INSERT INTO passkeys(user_id, credential_id, name, public_key, backup_eligible, backed_up, sign_count)
    SELECT $1::uuid, $2, $3, $4, $5, $6, $7::bigint
     WHERE (SELECT count(*) FROM passkeys WHERE user_id = $1::uuid) < 16
    ON CONFLICT DO NOTHING
    RETURNING user_id
)
INSERT INTO security_events(user_id, event_type)
SELECT user_id, 'passkey_added' FROM added RETURNING 1;
