SELECT 1 FROM users
WHERE id = $1::uuid AND suspension_id = $2::uuid AND password_hash = $3
    AND deleted_at IS NULL AND (cancel_before IS NULL OR cancel_before > clock_timestamp())
FOR NO KEY UPDATE;
