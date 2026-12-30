UPDATE devices
SET device_name = coalesce($3::text, device_name),
    trust_verifier = CASE WHEN $5::boolean THEN NULL ELSE trust_verifier END,
    trusted_until = CASE WHEN $5::boolean THEN NULL ELSE trusted_until END,
    binding_hash = CASE WHEN $4::boolean THEN NULL ELSE binding_hash END
WHERE user_id = $1::uuid AND id = $2::uuid
RETURNING id::text;
