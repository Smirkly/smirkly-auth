UPDATE qr_sign_ins SET state = $2, user_id = coalesce(user_id, $3::uuid),
                       session_id = coalesce(session_id, $4::uuid)
WHERE id = $1::uuid AND expires_at > clock_timestamp()
RETURNING 1;
