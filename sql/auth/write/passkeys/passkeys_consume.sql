DELETE FROM passkey_challenges
 WHERE verifier = $1 AND purpose = $2 AND expires_at > clock_timestamp()
   AND user_id IS NOT DISTINCT FROM $3::uuid
   AND session_id IS NOT DISTINCT FROM $4::uuid
RETURNING action, target;
