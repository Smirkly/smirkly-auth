UPDATE devices SET trust_verifier = NULL, trusted_until = NULL
WHERE user_id = $1::uuid AND trust_verifier IS NOT NULL;
