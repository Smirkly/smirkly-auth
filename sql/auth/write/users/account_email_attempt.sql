UPDATE email_changes SET attempts = attempts + 1
WHERE user_id = $1::uuid AND session_id = $2::uuid AND id = $3::uuid
  AND expires_at > clock_timestamp() AND attempts < $4
RETURNING code_hash;
