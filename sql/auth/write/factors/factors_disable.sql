WITH removed AS (
    DELETE FROM totp_factors WHERE user_id = $1::uuid RETURNING user_id
)
INSERT INTO security_events(user_id, event_type)
SELECT user_id, 'totp_disabled' FROM removed RETURNING 1;
