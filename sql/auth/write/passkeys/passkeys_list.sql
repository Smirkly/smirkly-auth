SELECT credential_id, name, backup_eligible, backed_up,
       floor(extract(epoch FROM last_used_at))::bigint AS last_used
  FROM passkeys WHERE user_id = $1::uuid
 ORDER BY created_at, credential_id;
