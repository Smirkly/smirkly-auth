-- Invalidate any outstanding authorizations from the lost key, including
-- cross-authorizations to remove the last surviving credential.
WITH removed AS (
    DELETE FROM passkeys WHERE user_id = $1::uuid AND credential_id = $2
    RETURNING user_id
), invalidated AS (
    DELETE FROM action_proofs WHERE user_id IN (SELECT user_id FROM removed)
)
INSERT INTO security_events(user_id, event_type)
SELECT user_id, 'passkey_removed' FROM removed RETURNING 1;
