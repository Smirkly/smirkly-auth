UPDATE totp_factors SET last_step = $2
WHERE user_id = $1::uuid AND last_step < $2 RETURNING 1;
