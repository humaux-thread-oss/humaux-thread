ALTER TABLE ops.backup_receipts
  DROP CONSTRAINT backup_receipts_backup_type_check,
  ADD CONSTRAINT backup_receipts_backup_type_check
    CHECK (backup_type IN ('full', 'diff', 'incr', 'knowledge'));
