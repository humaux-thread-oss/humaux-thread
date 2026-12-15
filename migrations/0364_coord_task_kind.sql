-- ADR-0103 D-A: existing tasks and older submitters represent work items.
-- The constant default avoids a rewrite. CHECK validation scans under ACCESS EXCLUSIVE.
ALTER TABLE coord.tasks
  ADD COLUMN kind text NOT NULL DEFAULT 'WORK'
    CONSTRAINT tasks_kind_check CHECK (kind IN ('WORK', 'GROUP', 'MILESTONE'));
