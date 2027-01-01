SELECT id::text AS id, event_type, occurred_at, outcome, device_id::text AS device_id
FROM security_events e
WHERE user_id = $1::uuid
  AND ($2::bigint IS NULL OR e.id < $2)
  AND occurred_at >= statement_timestamp() - interval '2160 hours'
ORDER BY e.id DESC
LIMIT $3::integer;
