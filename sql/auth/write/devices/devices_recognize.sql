WITH recognized AS (
    UPDATE devices d
    SET binding_hash = $2, device_type = $3::device_type_enum,
        os_version = $4,
        app_version = $5,
        last_seen_at = statement_timestamp()
    WHERE d.user_id = $1::uuid AND d.binding_hash IN ($2, $6::text)
      AND (d.last_seen_at >= statement_timestamp() - interval '2160 hours'
           OR EXISTS (
               SELECT 1 FROM sessions s
               WHERE s.device_id = d.id AND s.user_id = d.user_id
                 AND s.revoked_at IS NULL AND least(s.expires_at, s.absolute_expires_at) > statement_timestamp()
           ))
    RETURNING d.user_id, d.id
)
INSERT INTO security_events(user_id, device_id, event_type)
SELECT user_id, id, 'sign_in' FROM recognized
RETURNING device_id::text AS id;
