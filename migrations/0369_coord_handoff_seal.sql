-- ADR-0143 §3 / ADR-0109 / G05-H1: seal coord.handoffs as the immutable hand-off record.
-- The 0009 skeleton kept only tenant, optional task and summary. A seal now retains the task,
-- project, run, fence, authority versions, remaining items, original receipts and artifact
-- pointers. (tenant_id, idempotency_key) makes a same-intent retry one row. Runtime roles
-- cannot UPDATE or DELETE a sealed row. coord.locks is unchanged (ADR-0105 M18-13).
-- Ending a run stays coord.task_runs.finished_at plus the next claim's fencing_seq bump.

DO $guard$
BEGIN
  IF EXISTS (SELECT 1 FROM coord.handoffs) THEN
    RAISE EXCEPTION '0369 refuses a non-empty coord.handoffs: a 0009 skeleton row cannot be sealed';
  END IF;
END
$guard$;

ALTER TABLE coord.handoffs DROP CONSTRAINT handoffs_task_id_fkey;

ALTER TABLE coord.handoffs
  ALTER COLUMN task_id SET NOT NULL,
  ADD COLUMN project_id uuid NOT NULL,
  ADD COLUMN task_run_id uuid NOT NULL,
  ADD COLUMN fencing_token bigint NOT NULL,
  ADD COLUMN idempotency_key text NOT NULL,
  ADD COLUMN intent_sha256 text NOT NULL,
  ADD COLUMN task_project_version bigint NOT NULL,
  ADD COLUMN customer_binding_version bigint NOT NULL,
  ADD COLUMN authorization_epoch bigint NOT NULL,
  ADD COLUMN remaining_items jsonb NOT NULL,
  ADD COLUMN original_receipts jsonb NOT NULL,
  ADD COLUMN artifact_pointers jsonb NOT NULL,
  ADD CONSTRAINT handoffs_fencing_token_positive CHECK (fencing_token > 0),
  ADD CONSTRAINT handoffs_idempotency_key_shape
    CHECK (idempotency_key ~ '^[A-Za-z0-9._:-]{1,128}$'),
  ADD CONSTRAINT handoffs_intent_sha256_shape CHECK (intent_sha256 ~ '^[0-9a-f]{64}$'),
  ADD CONSTRAINT handoffs_task_project_version_nonnegative CHECK (task_project_version >= 0),
  ADD CONSTRAINT handoffs_customer_binding_version_nonnegative CHECK (customer_binding_version >= 0),
  ADD CONSTRAINT handoffs_authorization_epoch_nonnegative CHECK (authorization_epoch >= 0),
  ADD CONSTRAINT handoffs_remaining_items_array CHECK (jsonb_typeof(remaining_items) = 'array'),
  ADD CONSTRAINT handoffs_original_receipts_array CHECK (jsonb_typeof(original_receipts) = 'array'),
  ADD CONSTRAINT handoffs_artifact_pointers_array CHECK (jsonb_typeof(artifact_pointers) = 'array'),
  ADD CONSTRAINT handoffs_summary_length
    CHECK (summary IS NULL OR char_length(summary) BETWEEN 1 AND 8192),
  ADD CONSTRAINT handoffs_tenant_idempotency_key UNIQUE (tenant_id, idempotency_key),
  ADD CONSTRAINT handoffs_tenant_task_run_key UNIQUE (tenant_id, task_run_id),
  ADD CONSTRAINT handoffs_task_fkey FOREIGN KEY (tenant_id, task_id)
    REFERENCES coord.tasks (tenant_id, task_id),
  ADD CONSTRAINT handoffs_project_fkey FOREIGN KEY (tenant_id, project_id)
    REFERENCES private.continuity_projects (tenant_id, project_id);
-- task_run_id stays NOT NULL. A foreign key to EXCLUDED coord.task_runs would break
-- G-M23-3b backup closure, the same reason private.evidence_task_runs is EXCLUDED.
-- coord.check_handoff_seal() still requires the named run, task and fence, and an
-- active lease: finished_at IS NULL AND lease_expires_at > clock_timestamp().

CREATE INDEX handoffs_tenant_task_idx ON coord.handoffs (tenant_id, task_id);

-- INSERT proves the seal names the current task authority, the run's fence, and an active
-- lease (finished_at IS NULL AND lease_expires_at > clock_timestamp()). RLS still applies:
-- the inserting role must see the task and the run. UPDATE and DELETE never succeed.
CREATE FUNCTION coord.check_handoff_seal() RETURNS trigger
LANGUAGE plpgsql SET search_path = pg_catalog, coord AS $$
DECLARE
  task_project uuid;
  task_project_version bigint;
  task_binding_version bigint;
  task_epoch bigint;
  task_fence bigint;
  run_task uuid;
  run_fence bigint;
  run_finished_at timestamptz;
  run_lease_expires_at timestamptz;
BEGIN
  IF TG_OP <> 'INSERT' THEN
    RAISE EXCEPTION 'coord.handoffs records are immutable' USING ERRCODE = '23514';
  END IF;

  SELECT t.project_id, t.task_project_version, t.customer_binding_version,
         t.authorization_epoch, t.fencing_seq
    INTO task_project, task_project_version, task_binding_version, task_epoch, task_fence
    FROM coord.tasks t
   WHERE t.tenant_id = NEW.tenant_id AND t.task_id = NEW.task_id;

  SELECT r.task_id, r.fencing_token, r.finished_at, r.lease_expires_at
    INTO run_task, run_fence, run_finished_at, run_lease_expires_at
    FROM coord.task_runs r
   WHERE r.tenant_id = NEW.tenant_id AND r.task_run_id = NEW.task_run_id;

  IF task_project IS NULL
     OR run_task IS NULL
     OR run_task IS DISTINCT FROM NEW.task_id
     OR run_fence IS DISTINCT FROM NEW.fencing_token
     OR task_fence IS DISTINCT FROM NEW.fencing_token
     OR task_project IS DISTINCT FROM NEW.project_id
     OR task_project_version IS DISTINCT FROM NEW.task_project_version
     OR task_binding_version IS DISTINCT FROM NEW.customer_binding_version
     OR task_epoch IS DISTINCT FROM NEW.authorization_epoch
     OR run_finished_at IS NOT NULL
     OR run_lease_expires_at IS NULL
     OR run_lease_expires_at <= clock_timestamp() THEN
    RAISE EXCEPTION 'handoff seal must match the current task, run, fence and active lease'
      USING ERRCODE = '23514';
  END IF;
  RETURN NEW;
END;
$$;
ALTER FUNCTION coord.check_handoff_seal() OWNER TO role_migration_owner;
REVOKE ALL ON FUNCTION coord.check_handoff_seal() FROM PUBLIC;
CREATE TRIGGER handoffs_seal_insert BEFORE INSERT ON coord.handoffs
  FOR EACH ROW EXECUTE FUNCTION coord.check_handoff_seal();
CREATE TRIGGER handoffs_immutable BEFORE UPDATE OR DELETE ON coord.handoffs
  FOR EACH ROW EXECUTE FUNCTION coord.check_handoff_seal();
CREATE TRIGGER handoffs_immutable_truncate BEFORE TRUNCATE ON coord.handoffs
  FOR EACH STATEMENT EXECUTE FUNCTION coord.check_handoff_seal();

REVOKE ALL ON coord.handoffs FROM PUBLIC, role_gateway, role_private_worker,
  role_consolidation_worker, role_public_worker, role_retrieval_worker, role_batch_issuer,
  role_maintenance, role_admin;
GRANT SELECT, INSERT ON coord.handoffs TO role_gateway;
GRANT SELECT ON coord.handoffs TO role_private_worker, role_consolidation_worker,
  role_public_worker, role_retrieval_worker, role_maintenance;

COMMENT ON TABLE coord.handoffs IS
  'ADR-0143 §3: one immutable sealed hand-off per run and per (tenant, idempotency_key). COORD_DETAIL retention stays with M19; backup_catalog already lists this table.';
COMMENT ON COLUMN coord.handoffs.intent_sha256 IS
  'SHA-256 of the hand-off intent, lowercase hex. A retry with the same idempotency_key and a different digest is a conflict for the writer.';
