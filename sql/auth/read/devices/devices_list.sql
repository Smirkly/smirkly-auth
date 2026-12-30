SELECT d.id::text AS device_id, d.device_name,
       CASE WHEN d.os_version IS NULL THEN 'unknown' ELSE d.device_type::text END AS client_type,
       d.os_version, d.app_version, coalesce(d.last_seen_at, d.created_at) AS activity,
       CASE WHEN d.trusted_until > statement_timestamp() THEN d.trusted_until END AS trusted_until,
       d.binding_hash IS NOT NULL AS bound, s.id::text AS sid, s.token_family_id::text AS family_id
FROM devices d
LEFT JOIN sessions s ON s.user_id = d.user_id AND s.device_id = d.id
    AND s.revoked_at IS NULL AND least(s.expires_at, s.absolute_expires_at) > statement_timestamp()
WHERE d.user_id = $1::uuid
  AND (coalesce(d.last_seen_at, d.created_at) >= statement_timestamp() - interval '2160 hours'
       OR s.id IS NOT NULL)
ORDER BY activity DESC, d.id, s.created_at DESC, s.id;
