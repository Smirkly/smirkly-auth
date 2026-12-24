-- Keep any shortened expires_at so a rollback cannot revive expired sessions.
ALTER TABLE sessions
    DROP COLUMN absolute_expires_at,
    DROP COLUMN authenticated_at;
