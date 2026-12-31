-- Older writers omit purpose. Their failures keep the original classification.
ALTER TABLE sign_in_attempts ADD COLUMN purpose text NOT NULL DEFAULT 'sign_in'
    CHECK (purpose IN ('sign_in', 'action_confirmation'));

CREATE FUNCTION record_credential_failure() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
    INSERT INTO security_events(user_id, event_type, outcome)
    VALUES (NEW.user_id, NEW.purpose, 'rejected');
    RETURN NULL;
END;
$$;

DROP TRIGGER credentials_rejected_event ON sign_in_attempts;
CREATE TRIGGER credentials_rejected_event AFTER INSERT ON sign_in_attempts
    FOR EACH ROW WHEN (NEW.user_id IS NOT NULL) EXECUTE FUNCTION record_credential_failure();
