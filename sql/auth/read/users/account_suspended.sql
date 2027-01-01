SELECT id::text, username, email, password_hash, is_email_verified, suspension_id::text
FROM users WHERE lower(username) = $1 AND deleted_at IS NULL
    AND account_state = CASE WHEN $2::boolean THEN 'pending_deletion' ELSE 'deactivated' END
    AND (cancel_before IS NULL OR cancel_before > clock_timestamp());
