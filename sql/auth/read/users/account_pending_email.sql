SELECT email FROM email_changes
WHERE user_id = $1::uuid AND session_id = $2::uuid AND id = $3::uuid
  AND expires_at > clock_timestamp();
