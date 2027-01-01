SELECT state, expires_at <= clock_timestamp() AS expired,
       user_id::text, session_id::text, match_code, client_type::text,
       device_name, os_version, app_version
FROM qr_sign_ins
WHERE id = $1::uuid
  AND (secret_verifier = $2 OR
       (scan_verifier = $3 AND state = 'waiting') OR
       (user_id = $4::uuid AND session_id = $5::uuid))
FOR UPDATE;
