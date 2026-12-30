CREATE TABLE action_proofs (
    verifier text PRIMARY KEY,
    user_id uuid NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    session_id uuid NOT NULL REFERENCES sessions(id) ON DELETE CASCADE,
    expires_at timestamptz NOT NULL DEFAULT clock_timestamp() + interval '5 minutes'
);
CREATE INDEX proofs_by_owner ON action_proofs(user_id, expires_at);
CREATE INDEX proofs_by_session ON action_proofs(session_id);

CREATE TABLE recovery_codes (
    user_id uuid NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    verifier text NOT NULL,
    PRIMARY KEY (user_id, verifier)
);

CREATE TABLE totp_factors (
    user_id uuid PRIMARY KEY REFERENCES users(id) ON DELETE CASCADE,
    sealed_seed text NOT NULL,
    last_step bigint NOT NULL,
    activated_at timestamptz NOT NULL DEFAULT clock_timestamp()
);

CREATE TABLE totp_enrollments (
    user_id uuid PRIMARY KEY REFERENCES users(id) ON DELETE CASCADE,
    verifier text UNIQUE NOT NULL,
    sealed_seed text NOT NULL,
    session_id uuid REFERENCES sessions(id) ON DELETE CASCADE,
    recovery_verifier text,
    CHECK ((session_id IS NULL) <> (recovery_verifier IS NULL)),
    FOREIGN KEY (user_id, recovery_verifier)
        REFERENCES recovery_codes(user_id, verifier) ON DELETE CASCADE,
    expires_at timestamptz NOT NULL DEFAULT clock_timestamp() + interval '5 minutes'
);

CREATE TABLE factor_failures (
    user_id uuid PRIMARY KEY REFERENCES users(id) ON DELETE CASCADE,
    failure_count integer NOT NULL,
    reset_at timestamptz NOT NULL
);

CREATE FUNCTION cancel_pending_factors() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
    DELETE FROM totp_enrollments WHERE user_id = NEW.id;
    DELETE FROM action_proofs WHERE user_id = NEW.id;
    RETURN NULL;
END;
$$;
CREATE TRIGGER factor_password_changed AFTER UPDATE OF password_hash ON users
    FOR EACH ROW WHEN (OLD.password_hash IS DISTINCT FROM NEW.password_hash)
    EXECUTE FUNCTION cancel_pending_factors();

CREATE TRIGGER factor_alert AFTER INSERT ON security_events
    FOR EACH ROW WHEN (NEW.event_type IN ('recovery_codes_replaced','totp_enabled','totp_disabled','totp_recovered'))
    EXECUTE FUNCTION enqueue_security_alert();
