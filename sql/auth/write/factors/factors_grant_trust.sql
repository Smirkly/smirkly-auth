WITH granted AS (
    UPDATE devices d
       SET trust_verifier = $4, trusted_until = clock_timestamp() + interval '720 hours'
      FROM sessions s
     WHERE d.user_id = $1::uuid AND d.id = $2::uuid AND d.binding_hash IS NOT NULL
       AND s.id = $3::uuid AND s.user_id = d.user_id AND s.device_id = d.id
       AND EXISTS (SELECT 1 FROM totp_factors WHERE user_id = d.user_id)
    RETURNING d.user_id, d.id
)
INSERT INTO security_events(user_id, device_id, event_type)
SELECT user_id, id, 'device_trusted' FROM granted RETURNING 1;
