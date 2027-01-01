WITH cleanup AS (
    DELETE FROM qr_sign_ins WHERE id IN (
        SELECT id FROM qr_sign_ins WHERE expires_at < statement_timestamp() - interval '1 day'
        ORDER BY expires_at LIMIT 64 FOR UPDATE SKIP LOCKED
    )
)
INSERT INTO qr_sign_ins(id, scan_verifier, secret_verifier, match_code, bucket, next_bucket,
                        client_type, device_name, os_version, app_version)
SELECT $1::uuid, $2, $3, $4, $5, $10, $6::device_type_enum, $7, $8, $9
 WHERE (SELECT count(*) FROM qr_sign_ins
        WHERE (bucket IN ($5, $10) OR next_bucket IN ($5, $10))
          AND expires_at > statement_timestamp()) < 64
RETURNING 1;
