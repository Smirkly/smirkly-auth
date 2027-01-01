-- Follow rotations by primary key in one snapshot. A terminal revocation
-- has no successor. UNION also terminates if a replacement cycle exists.
WITH RECURSIVE chain AS (
    SELECT id, token_family_id, replaced_by_session_id, revoked_at,
           expires_at, absolute_expires_at
    FROM sessions
    WHERE user_id = $1::uuid AND id = $2::uuid

    UNION

    SELECT s.id, s.token_family_id, s.replaced_by_session_id, s.revoked_at,
           s.expires_at, s.absolute_expires_at
    FROM chain AS previous
    JOIN sessions AS s ON s.id = previous.replaced_by_session_id
    WHERE s.user_id = $1::uuid
      AND s.token_family_id = previous.token_family_id
      AND previous.revoked_at IS NOT NULL
)
SELECT EXISTS (
    SELECT 1
    FROM chain
    JOIN users AS owner ON owner.id = $1::uuid
    WHERE owner.deleted_at IS NULL AND owner.account_state = 'active'
      AND revoked_at IS NULL
      AND expires_at > clock_timestamp()
      AND absolute_expires_at > clock_timestamp()
      AND replaced_by_session_id IS NULL
);
