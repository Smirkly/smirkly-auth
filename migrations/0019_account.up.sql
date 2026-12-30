CREATE TRIGGER account_alert AFTER INSERT ON security_events
    FOR EACH ROW WHEN (NEW.event_type IN ('username_changed'))
    EXECUTE FUNCTION enqueue_security_alert();
