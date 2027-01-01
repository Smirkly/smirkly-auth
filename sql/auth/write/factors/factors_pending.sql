SELECT sealed_seed FROM totp_enrollments
 WHERE user_id = $1::uuid AND verifier = $2 AND session_id IS NOT DISTINCT FROM $3::uuid
   AND expires_at > clock_timestamp();
