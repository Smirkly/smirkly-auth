SELECT GREATEST(0, FLOOR(EXTRACT(EPOCH FROM (statement_timestamp() - MIN(created_at)))))::bigint
FROM email_outbox
WHERE status IN ('pending', 'processing')
  AND next_attempt_at <= statement_timestamp()
  AND (locked_until IS NULL OR locked_until <= statement_timestamp());
