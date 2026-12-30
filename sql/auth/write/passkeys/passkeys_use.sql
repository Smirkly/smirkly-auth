UPDATE passkeys
   SET last_used_at = clock_timestamp(), sign_count = $4::bigint, backed_up = $5
 WHERE user_id = $1::uuid AND credential_id = $2 AND public_key = $3
   AND (sign_count < $4::bigint OR (sign_count = 0 AND $4::bigint = 0))
   AND backup_eligible = $6
RETURNING 1;
