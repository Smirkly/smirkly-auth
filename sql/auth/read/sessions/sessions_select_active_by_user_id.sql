SELECT
    id::text AS id,
    device_id::text AS device_id,
    ip::text AS ip,
    user_agent,
    created_at,
    last_used_at,
    expires_at,
    absolute_expires_at
FROM sessions
WHERE user_id = $1::uuid
  AND revoked_at IS NULL
  AND expires_at > clock_timestamp()
  AND absolute_expires_at > clock_timestamp()
ORDER BY last_used_at DESC NULLS LAST, created_at DESC;
