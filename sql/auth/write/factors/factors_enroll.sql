-- An active recovery claim is exclusive. A lost response releases the claim
-- on expiry. Code replacement atomically drops the old claim via its FK.
INSERT INTO totp_enrollments (user_id, verifier, sealed_seed, session_id, recovery_verifier)
SELECT $1::uuid, $2, $3, $4::uuid, $5::text
 WHERE $4::uuid IS NOT NULL OR EXISTS (
    SELECT 1 FROM recovery_codes c JOIN totp_factors f USING(user_id)
     WHERE c.user_id = $1::uuid AND c.verifier = $5::text
 )
ON CONFLICT(user_id) DO UPDATE
    SET verifier = excluded.verifier, sealed_seed = excluded.sealed_seed,
        session_id = excluded.session_id, recovery_verifier = excluded.recovery_verifier,
        expires_at = excluded.expires_at
  WHERE totp_enrollments.expires_at <= clock_timestamp()
     OR (totp_enrollments.recovery_verifier IS NULL AND excluded.session_id IS NOT NULL)
RETURNING 1;
