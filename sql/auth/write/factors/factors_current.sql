SELECT sealed_seed, last_step FROM totp_factors WHERE user_id = $1::uuid;
