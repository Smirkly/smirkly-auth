DROP TRIGGER credentials_rejected_event ON sign_in_attempts;
CREATE TRIGGER credentials_rejected_event AFTER INSERT ON sign_in_attempts
    FOR EACH ROW WHEN (NEW.user_id IS NOT NULL) EXECUTE FUNCTION record_security_event();
DROP FUNCTION record_credential_failure();
ALTER TABLE sign_in_attempts DROP COLUMN purpose;
