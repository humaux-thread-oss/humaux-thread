-- ADR-0103 D-A: legacy tasks stay roots. GROUP and ancestry checks precede any product writer.
ALTER TABLE coord.tasks
  ADD COLUMN parent_task_id uuid,
  ADD CONSTRAINT tasks_parent_not_self CHECK (parent_task_id <> task_id),
  ADD CONSTRAINT tasks_parent_fkey FOREIGN KEY (tenant_id, parent_task_id)
    REFERENCES coord.tasks (tenant_id, task_id);

CREATE INDEX tasks_tenant_parent_idx ON coord.tasks (tenant_id, parent_task_id)
  WHERE parent_task_id IS NOT NULL;
