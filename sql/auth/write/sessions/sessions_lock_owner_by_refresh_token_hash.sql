SELECT id
FROM users
WHERE id = (SELECT user_id FROM sessions WHERE refresh_token_hash = $1)
FOR NO KEY UPDATE;
