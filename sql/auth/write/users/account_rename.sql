WITH changed AS (
    UPDATE users SET username = $2
    WHERE id = $1::uuid AND lower(username) <> $2
    RETURNING id
)
INSERT INTO security_events(user_id, event_type)
SELECT id, 'username_changed' FROM changed RETURNING user_id;
