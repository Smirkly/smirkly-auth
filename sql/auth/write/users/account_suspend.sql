WITH suspended AS (
    UPDATE users SET account_state = CASE WHEN $2::boolean THEN 'pending_deletion' ELSE 'deactivated' END,
                     suspension_id = gen_random_uuid(),
                     cancel_before = CASE WHEN $2 THEN date_trunc('second', clock_timestamp()) + interval '720 hours' END
    WHERE id = $1::uuid AND account_state = 'active' AND deleted_at IS NULL
    RETURNING id, cancel_before
), recorded AS (
    INSERT INTO security_events(user_id, event_type)
    SELECT id, CASE WHEN $2 THEN 'deletion_requested' ELSE 'account_deactivated' END
    FROM suspended
)
SELECT extract(epoch FROM cancel_before)::bigint FROM suspended;
