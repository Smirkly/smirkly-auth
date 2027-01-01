SELECT pg_advisory_xact_lock(hashtextextended('auth.passkeys:' || $1::text, 0));
