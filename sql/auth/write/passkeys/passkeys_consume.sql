DELETE FROM passkey_challenges
 WHERE verifier = $1 AND purpose = $2 AND expires_at > clock_timestamp()
   AND user_id IS NOT DISTINCT FROM $3::uuid
   AND session_id IS NOT DISTINCT FROM $4::uuid
   AND ($5::text IS NULL OR EXISTS (
       SELECT 1 FROM passkeys k
        WHERE k.credential_id = $5 AND k.valid_after <= passkey_challenges.issued_at
   ))
RETURNING action, target;
