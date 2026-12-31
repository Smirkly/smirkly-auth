SELECT
    id::text AS id,
    username,
    email,
    phone,
    password_hash,
    is_email_verified,
    is_phone_verified,
    created_at,
    password_updated_at,
    deleted_at
FROM users
WHERE id = $1::uuid
  AND deleted_at IS NULL AND account_state = 'active'
FOR NO KEY UPDATE;
