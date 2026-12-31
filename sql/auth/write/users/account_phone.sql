WITH changed AS (
    UPDATE users SET phone = CASE WHEN NOT $3::boolean THEN $2::text END,
                     is_phone_verified = false
    WHERE id = $1::uuid
      AND CASE WHEN $3 THEN phone = $2 ELSE phone IS DISTINCT FROM $2 END
    RETURNING id
)
INSERT INTO security_events(user_id, event_type)
SELECT id, CASE WHEN $3 THEN 'phone_removed' ELSE 'phone_changed' END FROM changed
RETURNING user_id;
