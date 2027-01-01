SELECT NOT EXISTS (
    SELECT 1 FROM factor_failures WHERE user_id = $1::uuid
      AND failure_count >= 5 AND reset_at > clock_timestamp()
);
