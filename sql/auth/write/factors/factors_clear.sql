WITH proofs AS (DELETE FROM action_proofs WHERE user_id = $1::uuid),
     pending AS (DELETE FROM totp_enrollments WHERE user_id = $1::uuid)
DELETE FROM factor_failures WHERE user_id = $1::uuid;
