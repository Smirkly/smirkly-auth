SELECT 1
FROM users
WHERE id = (SELECT user_id FROM sessions WHERE refresh_token_hash = $1)
  AND deleted_at IS NULL AND account_state = 'active'
FOR NO KEY UPDATE;
