CREATE TABLE qr_sign_ins (
    id uuid PRIMARY KEY,
    scan_verifier text NOT NULL,
    secret_verifier text NOT NULL,
    match_code text NOT NULL,
    bucket text NOT NULL,
    client_type device_type_enum NOT NULL,
    device_name text NOT NULL,
    os_version text NOT NULL,
    app_version text NOT NULL,
    state text NOT NULL DEFAULT 'waiting' CHECK (
        state IN ('waiting','scanned','approved','cancelled','rejected','collected')),
    -- Capture the exact authorizing session even after rotation. Never authorize
    -- from the snapshot alone. Collection locks and checks the live rows.
    user_id uuid,
    session_id uuid,
    expires_at timestamptz NOT NULL DEFAULT clock_timestamp() + interval '120 seconds',
    CHECK ((user_id IS NULL) = (session_id IS NULL)),
    CHECK (state IN ('waiting', 'cancelled') OR user_id IS NOT NULL)
);
CREATE INDEX qr_sign_ins_expiry ON qr_sign_ins(expires_at);
CREATE INDEX qr_sign_ins_budget ON qr_sign_ins(bucket, expires_at);
