-- Write both HMACs during rotation. Single-key writers still see their
-- bucket, including on the last write before retiring the previous key.
ALTER TABLE qr_sign_ins ADD COLUMN next_bucket text;
ALTER TABLE passkey_challenges ADD COLUMN next_bucket text;
CREATE INDEX qr_next_budget ON qr_sign_ins(next_bucket, expires_at) WHERE next_bucket IS NOT NULL;
CREATE INDEX passkeys_next_budget ON passkey_challenges(next_bucket, expires_at) WHERE next_bucket IS NOT NULL;
