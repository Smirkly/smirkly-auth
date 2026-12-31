WITH pending AS (
    DELETE FROM email_changes WHERE user_id = $1::uuid AND id = $2::uuid
        AND expires_at > clock_timestamp()
    RETURNING user_id, email
)
UPDATE users u SET email = p.email, is_email_verified = true
FROM pending p WHERE u.id = p.user_id RETURNING u.id;
