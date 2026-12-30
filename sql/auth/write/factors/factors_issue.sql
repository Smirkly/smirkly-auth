WITH cleanup AS (
    DELETE FROM action_proofs
     WHERE user_id = $1::uuid AND expires_at <= clock_timestamp()
)
INSERT INTO action_proofs(user_id, session_id, verifier)
VALUES ($1::uuid, $2::uuid, $3);
