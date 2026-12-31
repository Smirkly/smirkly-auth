DROP TRIGGER passkey_cutoff ON security_events;
DROP FUNCTION invalidate_passkey_challenges();
DROP TRIGGER passkey_alert ON security_events;
DROP TABLE passkey_challenges;
DROP TABLE passkeys;
