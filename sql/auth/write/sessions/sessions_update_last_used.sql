UPDATE sessions
SET last_used_at = GREATEST(COALESCE(last_used_at, $2), $2)
WHERE id = $1::uuid
  AND revoked_at IS NULL
  AND least(expires_at, absolute_expires_at) > clock_timestamp()
RETURNING id::text;
