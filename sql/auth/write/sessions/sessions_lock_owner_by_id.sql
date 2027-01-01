SELECT 1
FROM users
WHERE id = $1::uuid
  AND deleted_at IS NULL AND account_state = 'active'
FOR NO KEY UPDATE;
