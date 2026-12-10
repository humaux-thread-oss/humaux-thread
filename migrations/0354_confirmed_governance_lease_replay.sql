-- The previous gateway binary can still reserve BMO for confirmed direct governance writes.
CREATE OR REPLACE TRIGGER reject_legacy_pin_after_journal BEFORE INSERT ON control.usage_reservations
FOR EACH ROW WHEN (NEW.operation IN (
  'memory.pin', 'memory.unpin', 'memory.bind', 'memory.unbind', 'memory.confirm', 'memory.reject',
  'memory.supersede', 'memory.restore', 'memory.archive', 'memory.unarchive', 'memory.correct'
))
EXECUTE FUNCTION control.reject_legacy_pin_after_journal();
