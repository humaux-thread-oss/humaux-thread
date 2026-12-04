-- ADR-0101 D-D: M14 owns the optional restriction to the source project's subtree.
ALTER TABLE private.memory_applicability
  ADD COLUMN project_scope text NOT NULL DEFAULT 'EXACT',
  ADD CONSTRAINT memory_applicability_project_scope_check
    CHECK (project_scope IN ('EXACT','SUBTREE'));
