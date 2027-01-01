DELETE FROM action_proofs
WHERE user_id = $1::uuid AND session_id = $2::uuid AND verifier = $3
      AND expires_at > clock_timestamp()
RETURNING 1;
