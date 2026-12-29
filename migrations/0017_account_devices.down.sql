DROP TRIGGER session_device_activity ON sessions;
DROP FUNCTION record_device_activity();
DROP INDEX sessions_device_active;
DROP INDEX devices_owner;
ALTER TABLE devices DROP COLUMN binding_hash;
