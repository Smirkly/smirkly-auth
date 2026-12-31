-- Acquire both keys in the same order, then count in a new statement.
SELECT pg_advisory_xact_lock(lock_id) FROM (
    SELECT DISTINCT hashtextextended('auth.passkeys:' || bucket, 0) AS lock_id
    FROM (VALUES ($1::text), ($2::text)) AS keys(bucket)
    WHERE bucket IS NOT NULL ORDER BY lock_id
) locks;
