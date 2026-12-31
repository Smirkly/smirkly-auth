-- Retain all unique identifiers on suspended accounts. A fresh suspension
-- ID prevents a slow return request from undoing a later suspension.
ALTER TABLE users
    ADD COLUMN account_state text NOT NULL DEFAULT 'active',
    ADD COLUMN cancel_before timestamptz,
    ADD COLUMN suspension_id uuid,
    ADD CONSTRAINT account_state_valid CHECK (
        account_state IN ('active', 'deactivated', 'pending_deletion')
        AND (suspension_id IS NULL) = (account_state = 'active')
        AND (cancel_before IS NOT NULL) = (account_state = 'pending_deletion')
    );

CREATE TRIGGER suspend_pending_factors AFTER UPDATE OF account_state ON users
    FOR EACH ROW WHEN (NEW.account_state <> 'active')
    EXECUTE FUNCTION cancel_pending_factors();

-- Discoverable challenges can be issued without knowing the owner. Require
-- one issued after return, even if the client signed it while suspended.
CREATE TRIGGER restored_passkey_cutoff AFTER INSERT ON security_events
    FOR EACH ROW WHEN (NEW.event_type IN ('account_reactivated', 'deletion_cancelled'))
    EXECUTE FUNCTION invalidate_passkey_challenges();

CREATE TRIGGER account_alert AFTER INSERT ON security_events
    FOR EACH ROW WHEN (NEW.event_type IN ('username_changed',
'phone_changed', 'phone_removed',
'email_change_requested', 'email_replaced', 'email_changed',
'email_change_cancelled',
'account_deactivated', 'deletion_requested', 'deletion_cancelled', 'account_reactivated'))
    EXECUTE FUNCTION enqueue_security_alert();

CREATE TABLE email_changes (
    user_id uuid PRIMARY KEY REFERENCES users(id) ON DELETE CASCADE,
    id uuid NOT NULL UNIQUE,
    session_id uuid NOT NULL REFERENCES sessions(id) ON DELETE CASCADE,
    email text NOT NULL,
    code_hash text NOT NULL,
    attempts integer NOT NULL DEFAULT 0,
    expires_at timestamptz NOT NULL
);
CREATE INDEX email_changes_session ON email_changes(session_id);

CREATE FUNCTION cancel_session_email_change() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
    DELETE FROM email_changes WHERE session_id = NEW.id;
    RETURN NULL;
END;
$$;
CREATE TRIGGER session_cancel_email_change AFTER UPDATE OF revoked_at ON sessions
    FOR EACH ROW WHEN (OLD.revoked_at IS NULL AND NEW.revoked_at IS NOT NULL)
    EXECUTE FUNCTION cancel_session_email_change();

-- Only the explicitly queued farewell notice can go to the previous mailbox.
-- Every other alert retains the current verified address check.
CREATE OR REPLACE VIEW deliverable_security_alerts AS
SELECT job.id, event.occurred_at + interval '2160 hours' AS expires_at
FROM email_outbox job
JOIN security_events event ON event.id = job.security_event_id
JOIN users owner ON owner.id = event.user_id
WHERE job.template = 'security_alert'
  AND owner.is_email_verified AND owner.deleted_at IS NULL
  AND (lower(owner.email) = lower(job.to_email) OR event.event_type = 'email_replaced')
  AND event.occurred_at >= statement_timestamp() - interval '2160 hours';
