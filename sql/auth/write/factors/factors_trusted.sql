SELECT EXISTS (
    SELECT 1 FROM devices d
     WHERE d.user_id = $1::uuid AND d.id = $2::uuid AND d.binding_hash IS NOT NULL
       AND d.trust_verifier = $3 AND d.trusted_until > clock_timestamp()
       AND EXISTS (SELECT 1 FROM totp_factors WHERE user_id = d.user_id)
);
