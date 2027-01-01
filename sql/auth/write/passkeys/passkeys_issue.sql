WITH cleanup AS (
    DELETE FROM passkey_challenges WHERE verifier IN (
        SELECT verifier FROM passkey_challenges WHERE expires_at <= now()
        ORDER BY expires_at LIMIT 64 FOR UPDATE SKIP LOCKED
    )
)
INSERT INTO passkey_challenges(verifier, purpose, user_id, session_id, action, target, bucket)
SELECT $1, $2, $3::uuid, $4::uuid, $5, $6, $7
 WHERE (SELECT count(*) FROM passkey_challenges
         WHERE bucket = $7 AND expires_at > now()) < 64
RETURNING 1;
