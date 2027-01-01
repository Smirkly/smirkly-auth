ALTER TABLE password_reset_attempts
    DROP COLUMN purpose;
ALTER TABLE email_verification_attempts
    DROP COLUMN purpose;
