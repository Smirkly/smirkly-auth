-- Check wall time after acquiring the row, including any lock wait.
WITH locked AS MATERIALIZED (
    SELECT id, expires_at
    FROM email_verifications
    WHERE id = $1::uuid
      AND used_at IS NULL
      AND attempts < $3
    FOR UPDATE
)
UPDATE email_verifications AS target
SET used_at = $2
FROM locked
WHERE target.id = locked.id
  AND locked.expires_at > GREATEST($2, clock_timestamp())
RETURNING target.id::text AS id;
