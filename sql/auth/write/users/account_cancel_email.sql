WITH cancelled AS (
    DELETE FROM email_changes
    WHERE user_id = $1::uuid AND id = $2::uuid AND expires_at > clock_timestamp()
    RETURNING user_id
)
INSERT INTO security_events(user_id, event_type)
SELECT user_id, 'email_change_cancelled' FROM cancelled RETURNING user_id;
