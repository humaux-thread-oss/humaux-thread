-- The previous gateway binary can still reserve BMO for confirmed candidate decisions.
CREATE OR REPLACE TRIGGER reject_legacy_pin_after_journal BEFORE INSERT ON control.usage_reservations
FOR EACH ROW WHEN (NEW.operation IN (
  'memory.pin', 'memory.unpin', 'memory.bind', 'memory.unbind', 'memory.confirm', 'memory.reject'
) AND NEW.operation NOT IN ('memory.confirm', 'memory.reject'))
EXECUTE FUNCTION control.reject_legacy_pin_after_journal();
