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

CREATE TRIGGER factor_alert AFTER INSERT ON security_events
    FOR EACH ROW WHEN (NEW.event_type IN ('recovery_codes_replaced'))
    EXECUTE FUNCTION enqueue_security_alert();
