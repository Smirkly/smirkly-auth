ALTER TABLE sessions
    ADD COLUMN authenticated_at TIMESTAMPTZ,
    ADD COLUMN absolute_expires_at TIMESTAMPTZ;

-- Refresh used to create another row in the same family. Include revoked
-- ancestors so an upgrade cannot give an old sign-in a fresh 30-day window.
WITH families AS (
    SELECT user_id, token_family_id, MIN(created_at) AS signed_in_at
    FROM sessions
    GROUP BY user_id, token_family_id
)
UPDATE sessions AS s
SET authenticated_at = f.signed_in_at,
    absolute_expires_at = f.signed_in_at + INTERVAL '720 hours',
    expires_at = LEAST(s.expires_at, f.signed_in_at + INTERVAL '720 hours')
FROM families AS f
WHERE s.user_id = f.user_id AND s.token_family_id = f.token_family_id;

ALTER TABLE sessions
    ALTER COLUMN authenticated_at SET NOT NULL,
    ALTER COLUMN absolute_expires_at SET NOT NULL;
