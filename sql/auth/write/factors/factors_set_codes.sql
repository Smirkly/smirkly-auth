WITH codes AS (
    INSERT INTO recovery_codes(user_id, verifier)
    SELECT $1::uuid, unnest($2::text[])
)
INSERT INTO security_events(user_id, event_type) VALUES ($1::uuid, 'recovery_codes_replaced');
