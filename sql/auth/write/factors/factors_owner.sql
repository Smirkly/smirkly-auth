SELECT user_id::text FROM totp_enrollments
 WHERE verifier = $1 AND session_id IS NULL AND expires_at > clock_timestamp();
