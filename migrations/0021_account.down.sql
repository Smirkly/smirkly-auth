DO $$
BEGIN
    IF EXISTS (SELECT FROM users WHERE account_state <> 'active') THEN
        RAISE EXCEPTION 'cannot downgrade with suspended accounts';
    END IF;
    IF EXISTS (SELECT FROM email_changes WHERE expires_at > clock_timestamp()) THEN
        RAISE EXCEPTION 'wait for pending email changes to expire before downgrade';
    END IF;
END;
$$;
DROP TRIGGER restored_passkey_cutoff ON security_events;
DROP TRIGGER account_alert ON security_events;
DROP TRIGGER suspend_pending_factors ON users;
ALTER TABLE users DROP COLUMN account_state, DROP COLUMN cancel_before, DROP COLUMN suspension_id;
DROP TRIGGER session_cancel_email_change ON sessions;
DROP FUNCTION cancel_session_email_change();
DROP TABLE email_changes;
CREATE OR REPLACE VIEW deliverable_security_alerts AS
SELECT job.id, event.occurred_at + interval '2160 hours' AS expires_at
FROM email_outbox job
JOIN security_events event ON event.id = job.security_event_id
JOIN users owner ON owner.id = event.user_id
WHERE job.template = 'security_alert'
  AND owner.is_email_verified AND owner.deleted_at IS NULL
  AND lower(owner.email) = lower(job.to_email)
  AND event.occurred_at >= statement_timestamp() - interval '2160 hours';
