-- Owner lock held. Follow activity updates' session -> device lock order.
UPDATE sessions SET revoked_at = statement_timestamp()
WHERE user_id = $1::uuid AND device_id = $2::uuid AND revoked_at IS NULL;
