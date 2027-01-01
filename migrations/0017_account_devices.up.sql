ALTER TABLE devices ADD COLUMN binding_hash text;

CREATE UNIQUE INDEX devices_owner_binding
    ON devices (user_id, binding_hash) WHERE binding_hash IS NOT NULL;
CREATE INDEX devices_owner ON devices (user_id, last_seen_at DESC);
CREATE INDEX sessions_device_active ON sessions (user_id, device_id)
    WHERE revoked_at IS NULL;

CREATE FUNCTION record_device_activity() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
    UPDATE devices
       SET last_seen_at = greatest(last_seen_at, NEW.last_used_at, NEW.created_at)
     WHERE id = NEW.device_id AND user_id = NEW.user_id;
    RETURN NULL;
END;
$$;

CREATE TRIGGER session_device_activity
    AFTER INSERT OR UPDATE OF last_used_at ON sessions
    FOR EACH ROW WHEN (NEW.device_id IS NOT NULL)
    EXECUTE FUNCTION record_device_activity();

-- Include pre-upgrade rotations and expired sessions before retention runs.
WITH activity AS (
    SELECT user_id, device_id, max(greatest(created_at, last_used_at)) AS seen_at
    FROM sessions
    WHERE device_id IS NOT NULL
    GROUP BY user_id, device_id
)
UPDATE devices d SET last_seen_at = a.seen_at
FROM activity a
WHERE d.user_id = a.user_id AND d.id = a.device_id
  AND (d.last_seen_at IS NULL OR d.last_seen_at < a.seen_at);

-- No raw identifier, secret, IP, user agent or display text is recorded.
CREATE TABLE security_events (
    id bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    user_id uuid NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    device_id uuid,
    event_type text NOT NULL,
    outcome text NOT NULL DEFAULT 'success' CHECK (outcome IN ('success','rejected')),
    occurred_at timestamptz NOT NULL DEFAULT statement_timestamp()
);
CREATE INDEX security_events_owner ON security_events(user_id, id DESC);

-- Capture transitions shared by every writer. A replacement is rotation,
-- not a new sign-in or an explicit revocation.
CREATE FUNCTION record_security_event() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
    IF TG_TABLE_NAME = 'sessions' THEN
        INSERT INTO security_events(user_id, device_id, event_type)
        VALUES (NEW.user_id, NEW.device_id, 'session_revoked');
    ELSIF TG_TABLE_NAME = 'devices' THEN
        INSERT INTO security_events(user_id, device_id, event_type)
        VALUES (NEW.user_id, NEW.id, CASE WHEN TG_OP = 'INSERT' THEN 'new_device' ELSE 'binding_removed' END);
    ELSIF TG_TABLE_NAME = 'users' THEN
        INSERT INTO security_events(user_id, event_type) VALUES (NEW.id, 'password_changed');
    ELSIF TG_TABLE_NAME = 'sign_in_attempts' THEN
        INSERT INTO security_events(user_id, event_type, outcome) VALUES (NEW.user_id, 'sign_in', 'rejected');
    END IF;
    RETURN NULL;
END;
$$;

CREATE TRIGGER session_revoked_event AFTER UPDATE OF revoked_at ON sessions
    FOR EACH ROW WHEN (OLD.revoked_at IS NULL AND NEW.revoked_at IS NOT NULL
                       AND NEW.replaced_by_session_id IS NULL
                       AND least(NEW.expires_at, NEW.absolute_expires_at) > statement_timestamp())
    EXECUTE FUNCTION record_security_event();
CREATE TRIGGER device_added_event AFTER INSERT ON devices
    FOR EACH ROW EXECUTE FUNCTION record_security_event();
CREATE TRIGGER binding_removed_event AFTER UPDATE OF binding_hash ON devices
    FOR EACH ROW WHEN (OLD.binding_hash IS NOT NULL AND NEW.binding_hash IS NULL)
    EXECUTE FUNCTION record_security_event();
CREATE TRIGGER password_changed_event AFTER UPDATE OF password_hash ON users
    FOR EACH ROW WHEN (OLD.password_hash IS DISTINCT FROM NEW.password_hash)
    EXECUTE FUNCTION record_security_event();
CREATE TRIGGER credentials_rejected_event AFTER INSERT ON sign_in_attempts
    FOR EACH ROW WHEN (NEW.user_id IS NOT NULL) EXECUTE FUNCTION record_security_event();

ALTER TABLE email_outbox ADD COLUMN security_event_id bigint;
CREATE UNIQUE INDEX one_alert_per_event ON email_outbox(security_event_id)
    WHERE security_event_id IS NOT NULL;

CREATE FUNCTION enqueue_security_alert() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
    INSERT INTO email_outbox(to_email, template, payload, correlation_id, security_event_id)
    SELECT email, 'security_alert',
           jsonb_build_object('event_type', NEW.event_type, 'occurred_utc',
                              to_char(NEW.occurred_at AT TIME ZONE 'UTC', 'YYYY-MM-DD HH24:MI:SS')),
           NEW.id::text, NEW.id
    FROM users WHERE id = NEW.user_id AND is_email_verified AND email IS NOT NULL
                     AND deleted_at IS NULL;
    RETURN NULL;
END;
$$;
CREATE TRIGGER security_alert AFTER INSERT ON security_events
    FOR EACH ROW WHEN (NEW.event_type IN ('new_device','binding_removed','password_changed'))
    EXECUTE FUNCTION enqueue_security_alert();

-- Re-evaluate the current owner, address and event age at both worker
-- boundaries. Do not retain eligibility from an earlier claim.
CREATE VIEW deliverable_security_alerts AS
SELECT job.id, event.occurred_at + interval '2160 hours' AS expires_at
FROM email_outbox job
JOIN security_events event ON event.id = job.security_event_id
JOIN users owner ON owner.id = event.user_id
WHERE job.template = 'security_alert'
  AND owner.is_email_verified AND owner.deleted_at IS NULL
  AND lower(owner.email) = lower(job.to_email)
  AND event.occurred_at >= statement_timestamp() - interval '2160 hours';
