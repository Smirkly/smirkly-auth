SELECT id
FROM users
WHERE id = $1::uuid
FOR NO KEY UPDATE;
