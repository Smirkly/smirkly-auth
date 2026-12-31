WITH rejected AS (
INSERT INTO factor_failures(user_id, failure_count, reset_at)
VALUES ($1::uuid, 1, clock_timestamp() + interval '15 minutes')
ON CONFLICT (user_id) DO UPDATE SET
    failure_count = CASE WHEN factor_failures.reset_at <= statement_timestamp()
                         THEN 1 ELSE factor_failures.failure_count + 1 END,
    reset_at = CASE WHEN factor_failures.reset_at <= statement_timestamp()
                    THEN excluded.reset_at ELSE factor_failures.reset_at END
RETURNING user_id
)
INSERT INTO security_events(user_id, event_type, outcome)
SELECT user_id, $2, 'rejected' FROM rejected;
