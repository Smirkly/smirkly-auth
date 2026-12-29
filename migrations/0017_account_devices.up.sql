ALTER TABLE devices ADD COLUMN binding_hash text;

CREATE UNIQUE INDEX devices_owner_binding
    ON devices (user_id, binding_hash) WHERE binding_hash IS NOT NULL;
CREATE INDEX devices_owner ON devices (user_id, last_seen_at DESC);
CREATE INDEX sessions_device_active ON sessions (device_id, user_id)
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
