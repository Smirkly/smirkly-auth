SELECT user_id::text, public_key, backup_eligible, backed_up, sign_count
 FROM passkeys WHERE credential_id = $1;
