-- Existing rows and older writers have no purpose. Count them in both budgets.
ALTER TABLE password_reset_attempts
    ADD COLUMN purpose TEXT CHECK (purpose IN ('delivery', 'confirmation'));
ALTER TABLE email_verification_attempts
    ADD COLUMN purpose TEXT CHECK (purpose IN ('delivery', 'confirmation'));
