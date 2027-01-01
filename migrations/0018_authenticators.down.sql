DO $$
BEGIN
    IF EXISTS (SELECT 1 FROM totp_factors) THEN
        RAISE EXCEPTION 'Cannot remove enforced MFA. Migrate enrolled accounts first.';
    END IF;
END;
$$;
DROP TRIGGER factor_password_changed ON users;
DROP FUNCTION cancel_pending_factors();
DROP TRIGGER device_trust_revoked ON devices;
DROP FUNCTION record_trust_revocation();
ALTER TABLE devices DROP CONSTRAINT bound_trust, DROP COLUMN trust_verifier, DROP COLUMN trusted_until;
DROP TABLE totp_enrollments, totp_factors, factor_failures;
DROP TRIGGER factor_alert ON security_events;
DROP TABLE recovery_codes, action_proofs;
