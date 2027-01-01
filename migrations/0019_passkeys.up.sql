CREATE TABLE passkeys (
    credential_id text PRIMARY KEY CHECK (length(credential_id) BETWEEN 1 AND 1364),
    user_id uuid NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    name text NOT NULL CHECK (length(name) BETWEEN 1 AND 80),
    public_key text NOT NULL,
    backup_eligible boolean NOT NULL,
    backed_up boolean NOT NULL CHECK (NOT backed_up OR backup_eligible),
    sign_count bigint NOT NULL CHECK (sign_count BETWEEN 0 AND 4294967295),
    created_at timestamptz NOT NULL DEFAULT clock_timestamp(),
    valid_after timestamptz NOT NULL DEFAULT clock_timestamp(),
    last_used_at timestamptz
);
CREATE INDEX passkeys_by_owner ON passkeys(user_id, created_at);

CREATE TABLE passkey_challenges (
    verifier text PRIMARY KEY,
    purpose text NOT NULL CHECK (purpose IN ('register','sign_in','confirm')),
    user_id uuid REFERENCES users(id) ON DELETE CASCADE,
    session_id uuid REFERENCES sessions(id) ON DELETE CASCADE,
    CHECK ((purpose = 'sign_in') = (user_id IS NULL)),
    CHECK ((user_id IS NULL) = (session_id IS NULL)),
    action text NOT NULL,
    target text NOT NULL,
    bucket text NOT NULL,
    issued_at timestamptz NOT NULL DEFAULT clock_timestamp(),
    expires_at timestamptz NOT NULL DEFAULT clock_timestamp() + interval '2 minutes'
);
CREATE INDEX passkey_expiry ON passkey_challenges(expires_at);
CREATE INDEX passkey_bucket ON passkey_challenges(bucket, expires_at);
CREATE INDEX passkey_session ON passkey_challenges(session_id);

-- Discoverable sign-in challenges have no account until the credential
-- arrives. Move the account's cutoff under the same owner lock as revocation.
CREATE FUNCTION invalidate_passkey_challenges() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
    DELETE FROM passkey_challenges WHERE user_id = NEW.user_id;
    UPDATE passkeys SET valid_after = clock_timestamp() WHERE user_id = NEW.user_id;
    RETURN NULL;
END;
$$;
CREATE TRIGGER passkey_cutoff AFTER INSERT ON security_events
    FOR EACH ROW WHEN (NEW.event_type IN
        ('account_deactivated','deletion_requested','password_changed','totp_recovered'))
    EXECUTE FUNCTION invalidate_passkey_challenges();

CREATE TRIGGER passkey_alert AFTER INSERT ON security_events
    FOR EACH ROW WHEN (NEW.event_type IN ('passkey_added','passkey_removed'))
    EXECUTE FUNCTION enqueue_security_alert();
