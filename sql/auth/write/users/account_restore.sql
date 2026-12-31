WITH restored AS (
    UPDATE users SET account_state = 'active', suspension_id = NULL, cancel_before = NULL
    WHERE id = $1::uuid AND suspension_id = $2::uuid AND deleted_at IS NULL
        AND account_state = CASE WHEN $3::boolean THEN 'pending_deletion' ELSE 'deactivated' END
        AND (cancel_before IS NULL OR cancel_before > clock_timestamp())
    RETURNING id
)
INSERT INTO security_events(user_id, event_type)
SELECT id, CASE WHEN $3 THEN 'deletion_cancelled' ELSE 'account_reactivated' END FROM restored
RETURNING user_id;
