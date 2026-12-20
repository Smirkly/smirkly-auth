CREATE UNIQUE INDEX sessions_refresh_token_hash_uniq
    ON sessions (refresh_token_hash);
