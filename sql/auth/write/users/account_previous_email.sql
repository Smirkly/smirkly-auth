INSERT INTO security_events(user_id, event_type)
SELECT id, 'email_replaced' FROM users
WHERE id = $1::uuid AND email IS NOT NULL AND is_email_verified;
