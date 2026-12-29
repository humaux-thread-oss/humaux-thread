-- ADR-0106 D-B / D-D and ADR-0080 D-C: sealed candidates and the single acceptance store.
-- coord.task_runs and ops.jobs stay EXCLUDED, so this migration stores their ids without
-- a foreign key (G-M23-3b). coord.handoffs is unchanged.

CREATE TABLE coord.task_plan_revisions (
  tenant_id uuid NOT NULL,
  plan_revision_id uuid NOT NULL DEFAULT uuidv7(),
  task_id uuid NOT NULL,
  revision bigint NOT NULL,
  gate_policy jsonb NOT NULL,
  created_at timestamptz NOT NULL DEFAULT now(),
  PRIMARY KEY (tenant_id, plan_revision_id),
  CONSTRAINT task_plan_revisions_task_revision_key UNIQUE (tenant_id, task_id, revision),
  CONSTRAINT task_plan_revisions_tenant_revision_task_key
    UNIQUE (tenant_id, plan_revision_id, task_id),
  CONSTRAINT task_plan_revisions_revision_positive CHECK (revision > 0),
  CONSTRAINT task_plan_revisions_gate_policy_object CHECK (jsonb_typeof(gate_policy) = 'object'),
  CONSTRAINT task_plan_revisions_task_fkey FOREIGN KEY (tenant_id, task_id)
    REFERENCES coord.tasks (tenant_id, task_id)
);

CREATE TABLE coord.candidates (
  tenant_id uuid NOT NULL,
  candidate_id uuid NOT NULL DEFAULT uuidv7(),
  task_id uuid NOT NULL,
  plan_revision_id uuid NOT NULL,
  head_sha text,
  manifest_digest text,
  sealed_at timestamptz,
  members_digest text,
  created_at timestamptz NOT NULL DEFAULT now(),
  PRIMARY KEY (tenant_id, candidate_id),
  CONSTRAINT candidates_tenant_candidate_task_key UNIQUE (tenant_id, candidate_id, task_id),
  CONSTRAINT candidates_head_shape CHECK (
    (head_sha IS NOT NULL AND manifest_digest IS NULL AND head_sha ~ '^[0-9a-f]{40}$')
    OR (manifest_digest IS NOT NULL AND head_sha IS NULL AND manifest_digest ~ '^[0-9a-f]{64}$')
  ),
  CONSTRAINT candidates_seal_shape CHECK (
    (sealed_at IS NULL AND members_digest IS NULL)
    OR (sealed_at IS NOT NULL AND members_digest ~ '^[0-9a-f]{64}$')
  ),
  CONSTRAINT candidates_task_fkey FOREIGN KEY (tenant_id, task_id)
    REFERENCES coord.tasks (tenant_id, task_id),
  CONSTRAINT candidates_plan_revision_fkey FOREIGN KEY (tenant_id, plan_revision_id, task_id)
    REFERENCES coord.task_plan_revisions (tenant_id, plan_revision_id, task_id)
);

CREATE UNIQUE INDEX candidates_task_revision_head_sha_uidx
  ON coord.candidates (tenant_id, task_id, plan_revision_id, head_sha)
  WHERE head_sha IS NOT NULL;
CREATE UNIQUE INDEX candidates_task_revision_manifest_uidx
  ON coord.candidates (tenant_id, task_id, plan_revision_id, manifest_digest)
  WHERE manifest_digest IS NOT NULL;

CREATE TABLE coord.candidate_members (
  tenant_id uuid NOT NULL,
  member_id uuid NOT NULL DEFAULT uuidv7(),
  candidate_id uuid NOT NULL,
  member_role text NOT NULL,
  instance_id uuid NOT NULL,
  task_run_id uuid,
  parent_instance_id uuid,
  lineage_digest text,
  PRIMARY KEY (tenant_id, member_id),
  CONSTRAINT candidate_members_candidate_role_instance_key
    UNIQUE (tenant_id, candidate_id, member_role, instance_id),
  CONSTRAINT candidate_members_role_check
    CHECK (member_role IN ('INPUT', 'CONTRIBUTOR', 'OUTPUT', 'CHILD')),
  CONSTRAINT candidate_members_lineage_digest_shape
    CHECK (lineage_digest IS NULL OR lineage_digest ~ '^[0-9a-f]{64}$'),
  CONSTRAINT candidate_members_candidate_fkey FOREIGN KEY (tenant_id, candidate_id)
    REFERENCES coord.candidates (tenant_id, candidate_id)
);

CREATE TABLE coord.outputs (
  tenant_id uuid NOT NULL,
  output_id uuid NOT NULL DEFAULT uuidv7(),
  task_id uuid NOT NULL,
  candidate_id uuid,
  task_run_id uuid NOT NULL,
  head_sha text NOT NULL,
  recorded_at timestamptz NOT NULL DEFAULT now(),
  PRIMARY KEY (tenant_id, output_id),
  CONSTRAINT outputs_run_head_key UNIQUE (tenant_id, task_run_id, head_sha),
  CONSTRAINT outputs_head_sha_shape CHECK (head_sha ~ '^[0-9a-f]{40}$'),
  CONSTRAINT outputs_task_fkey FOREIGN KEY (tenant_id, task_id)
    REFERENCES coord.tasks (tenant_id, task_id),
  CONSTRAINT outputs_candidate_fkey FOREIGN KEY (tenant_id, candidate_id, task_id)
    REFERENCES coord.candidates (tenant_id, candidate_id, task_id)
);

CREATE TABLE coord.run_inputs (
  tenant_id uuid NOT NULL,
  run_input_id uuid NOT NULL DEFAULT uuidv7(),
  task_id uuid NOT NULL,
  task_run_id uuid NOT NULL,
  input_ref text NOT NULL,
  recorded_at timestamptz NOT NULL DEFAULT now(),
  PRIMARY KEY (tenant_id, run_input_id),
  CONSTRAINT run_inputs_ref_present CHECK (char_length(input_ref) BETWEEN 1 AND 512),
  CONSTRAINT run_inputs_task_fkey FOREIGN KEY (tenant_id, task_id)
    REFERENCES coord.tasks (tenant_id, task_id)
);

CREATE TABLE private.run_acceptances (
  tenant_id uuid NOT NULL,
  acceptance_id uuid NOT NULL DEFAULT uuidv7(),
  task_id uuid NOT NULL,
  candidate_id uuid NOT NULL,
  task_run_id uuid NOT NULL,
  gate_kind text NOT NULL,
  verifier_kind text NOT NULL,
  evidence_origin text NOT NULL,
  evidence_id uuid NOT NULL,
  criterion_id text NOT NULL,
  criterion_version text NOT NULL,
  receipt_head_sha text NOT NULL,
  receipt_environment text NOT NULL,
  receipt_attempt integer NOT NULL,
  result text NOT NULL,
  recorded_at timestamptz NOT NULL DEFAULT now(),
  revoked_at timestamptz,
  revocation_provenance text,
  job_idempotency_key text NOT NULL,
  PRIMARY KEY (tenant_id, acceptance_id),
  CONSTRAINT run_acceptances_job_idempotency_key UNIQUE (tenant_id, job_idempotency_key),
  CONSTRAINT run_acceptances_candidate_gate_attempt_key
    UNIQUE (tenant_id, candidate_id, gate_kind, receipt_attempt),
  CONSTRAINT run_acceptances_gate_kind_check CHECK (gate_kind IN (
    'STRUCTURE', 'USABILITY', 'AUTOMATED_TEST', 'INDEPENDENT_REVIEW', 'ACCEPTANCE'
  )),
  CONSTRAINT run_acceptances_verifier_kind_check CHECK (verifier_kind IN (
    'CI', 'USER', 'AGENT_CHECK', 'EXTERNAL_METRIC'
  )),
  CONSTRAINT run_acceptances_evidence_origin_check CHECK (evidence_origin IN (
    'DirectUserInput', 'UserConfirmed', 'TenantAdmin', 'AuthenticatedAgent',
    'TrustedConnector', 'ToolResult', 'UploadedArtifact', 'ExternalContent', 'SystemMigration'
  )),
  CONSTRAINT run_acceptances_result_check CHECK (result IN ('PASS', 'FAIL', 'PENDING', 'UNKNOWN')),
  CONSTRAINT run_acceptances_receipt_head_sha_shape CHECK (receipt_head_sha ~ '^[0-9a-f]{40}$'),
  CONSTRAINT run_acceptances_receipt_environment_present
    CHECK (char_length(receipt_environment) BETWEEN 1 AND 128),
  CONSTRAINT run_acceptances_receipt_attempt_positive CHECK (receipt_attempt > 0),
  CONSTRAINT run_acceptances_criterion_present CHECK (
    char_length(criterion_id) BETWEEN 1 AND 256
    AND char_length(criterion_version) BETWEEN 1 AND 64
  ),
  CONSTRAINT run_acceptances_job_key_present CHECK (char_length(job_idempotency_key) BETWEEN 1 AND 256),
  CONSTRAINT run_acceptances_revocation_shape CHECK (
    (revoked_at IS NULL AND revocation_provenance IS NULL)
    OR (revoked_at IS NOT NULL AND char_length(revocation_provenance) BETWEEN 1 AND 1024)
  ),
  CONSTRAINT run_acceptances_task_fkey FOREIGN KEY (tenant_id, task_id)
    REFERENCES coord.tasks (tenant_id, task_id),
  CONSTRAINT run_acceptances_candidate_fkey FOREIGN KEY (tenant_id, candidate_id, task_id)
    REFERENCES coord.candidates (tenant_id, candidate_id, task_id),
  CONSTRAINT run_acceptances_evidence_fkey FOREIGN KEY (tenant_id, evidence_id)
    REFERENCES private.evidence_objects (tenant_id, evidence_id)
);

CREATE FUNCTION coord.reject_acceptance_mutation() RETURNS trigger
LANGUAGE plpgsql SET search_path = pg_catalog AS $$
BEGIN
  RAISE EXCEPTION '% is immutable', TG_TABLE_NAME USING ERRCODE = '23514';
END;
$$;

CREATE FUNCTION coord.guard_candidate_write() RETURNS trigger
LANGUAGE plpgsql SET search_path = pg_catalog, coord AS $$
BEGIN
  IF TG_OP = 'DELETE' THEN
    RAISE EXCEPTION 'coord.candidates rows are immutable' USING ERRCODE = '23514';
  END IF;
  IF TG_OP = 'UPDATE' THEN
    IF OLD.sealed_at IS NOT NULL THEN
      RAISE EXCEPTION 'sealed coord.candidates rows are immutable' USING ERRCODE = '23514';
    END IF;
    IF NEW.tenant_id IS DISTINCT FROM OLD.tenant_id
       OR NEW.candidate_id IS DISTINCT FROM OLD.candidate_id
       OR NEW.task_id IS DISTINCT FROM OLD.task_id
       OR NEW.plan_revision_id IS DISTINCT FROM OLD.plan_revision_id
       OR NEW.head_sha IS DISTINCT FROM OLD.head_sha
       OR NEW.manifest_digest IS DISTINCT FROM OLD.manifest_digest
       OR NEW.created_at IS DISTINCT FROM OLD.created_at
       OR NEW.sealed_at IS NULL
       OR NEW.members_digest IS NULL THEN
      RAISE EXCEPTION 'coord.candidates seal may only set sealed_at and members_digest'
        USING ERRCODE = '23514';
    END IF;
  END IF;
  RETURN NEW;
END;
$$;

CREATE FUNCTION coord.guard_candidate_member_write() RETURNS trigger
LANGUAGE plpgsql SET search_path = pg_catalog, coord AS $$
DECLARE
  sealed timestamptz;
BEGIN
  IF TG_OP <> 'INSERT' THEN
    RAISE EXCEPTION 'coord.candidate_members rows are immutable' USING ERRCODE = '23514';
  END IF;
  SELECT c.sealed_at INTO sealed
    FROM coord.candidates c
   WHERE c.tenant_id = NEW.tenant_id AND c.candidate_id = NEW.candidate_id;
  IF sealed IS NOT NULL THEN
    RAISE EXCEPTION 'sealed candidate members are immutable' USING ERRCODE = '23514';
  END IF;
  RETURN NEW;
END;
$$;

CREATE FUNCTION private.guard_run_acceptance_insert() RETURNS trigger
LANGUAGE plpgsql SET search_path = pg_catalog, coord, private AS $$
DECLARE
  sealed timestamptz;
  candidate_head text;
BEGIN
  SELECT c.sealed_at, c.head_sha INTO sealed, candidate_head
    FROM coord.candidates c
   WHERE c.tenant_id = NEW.tenant_id
     AND c.candidate_id = NEW.candidate_id
     AND c.task_id = NEW.task_id;
  IF sealed IS NULL THEN
    RAISE EXCEPTION 'acceptance requires a sealed candidate' USING ERRCODE = '23514';
  END IF;
  IF candidate_head IS NOT NULL AND NEW.receipt_head_sha IS DISTINCT FROM candidate_head THEN
    RAISE EXCEPTION 'acceptance receipt head_sha must bind the candidate head'
      USING ERRCODE = '23514';
  END IF;
  RETURN NEW;
END;
$$;

ALTER FUNCTION coord.reject_acceptance_mutation() OWNER TO role_migration_owner;
ALTER FUNCTION coord.guard_candidate_write() OWNER TO role_migration_owner;
ALTER FUNCTION coord.guard_candidate_member_write() OWNER TO role_migration_owner;
ALTER FUNCTION private.guard_run_acceptance_insert() OWNER TO role_migration_owner;
REVOKE ALL ON FUNCTION coord.reject_acceptance_mutation() FROM PUBLIC;
REVOKE ALL ON FUNCTION coord.guard_candidate_write() FROM PUBLIC;
REVOKE ALL ON FUNCTION coord.guard_candidate_member_write() FROM PUBLIC;
REVOKE ALL ON FUNCTION private.guard_run_acceptance_insert() FROM PUBLIC;

CREATE TRIGGER task_plan_revisions_immutable
  BEFORE UPDATE OR DELETE ON coord.task_plan_revisions
  FOR EACH ROW EXECUTE FUNCTION coord.reject_acceptance_mutation();
CREATE TRIGGER task_plan_revisions_immutable_truncate
  BEFORE TRUNCATE ON coord.task_plan_revisions
  FOR EACH STATEMENT EXECUTE FUNCTION coord.reject_acceptance_mutation();

CREATE TRIGGER candidates_guard
  BEFORE UPDATE OR DELETE ON coord.candidates
  FOR EACH ROW EXECUTE FUNCTION coord.guard_candidate_write();
CREATE TRIGGER candidates_immutable_truncate
  BEFORE TRUNCATE ON coord.candidates
  FOR EACH STATEMENT EXECUTE FUNCTION coord.reject_acceptance_mutation();

CREATE TRIGGER candidate_members_guard
  BEFORE INSERT OR UPDATE OR DELETE ON coord.candidate_members
  FOR EACH ROW EXECUTE FUNCTION coord.guard_candidate_member_write();
CREATE TRIGGER candidate_members_immutable_truncate
  BEFORE TRUNCATE ON coord.candidate_members
  FOR EACH STATEMENT EXECUTE FUNCTION coord.reject_acceptance_mutation();

CREATE TRIGGER outputs_immutable
  BEFORE UPDATE OR DELETE ON coord.outputs
  FOR EACH ROW EXECUTE FUNCTION coord.reject_acceptance_mutation();
CREATE TRIGGER outputs_immutable_truncate
  BEFORE TRUNCATE ON coord.outputs
  FOR EACH STATEMENT EXECUTE FUNCTION coord.reject_acceptance_mutation();

CREATE TRIGGER run_inputs_immutable
  BEFORE UPDATE OR DELETE ON coord.run_inputs
  FOR EACH ROW EXECUTE FUNCTION coord.reject_acceptance_mutation();
CREATE TRIGGER run_inputs_immutable_truncate
  BEFORE TRUNCATE ON coord.run_inputs
  FOR EACH STATEMENT EXECUTE FUNCTION coord.reject_acceptance_mutation();

CREATE TRIGGER run_acceptances_insert_guard
  BEFORE INSERT ON private.run_acceptances
  FOR EACH ROW EXECUTE FUNCTION private.guard_run_acceptance_insert();
CREATE TRIGGER run_acceptances_immutable
  BEFORE UPDATE OR DELETE ON private.run_acceptances
  FOR EACH ROW EXECUTE FUNCTION coord.reject_acceptance_mutation();
CREATE TRIGGER run_acceptances_immutable_truncate
  BEFORE TRUNCATE ON private.run_acceptances
  FOR EACH STATEMENT EXECUTE FUNCTION coord.reject_acceptance_mutation();

ALTER TABLE coord.task_plan_revisions OWNER TO role_migration_owner;
ALTER TABLE coord.candidates OWNER TO role_migration_owner;
ALTER TABLE coord.candidate_members OWNER TO role_migration_owner;
ALTER TABLE coord.outputs OWNER TO role_migration_owner;
ALTER TABLE coord.run_inputs OWNER TO role_migration_owner;
ALTER TABLE private.run_acceptances OWNER TO role_migration_owner;

ALTER TABLE coord.task_plan_revisions ENABLE ROW LEVEL SECURITY;
ALTER TABLE coord.task_plan_revisions FORCE ROW LEVEL SECURITY;
ALTER TABLE coord.candidates ENABLE ROW LEVEL SECURITY;
ALTER TABLE coord.candidates FORCE ROW LEVEL SECURITY;
ALTER TABLE coord.candidate_members ENABLE ROW LEVEL SECURITY;
ALTER TABLE coord.candidate_members FORCE ROW LEVEL SECURITY;
ALTER TABLE coord.outputs ENABLE ROW LEVEL SECURITY;
ALTER TABLE coord.outputs FORCE ROW LEVEL SECURITY;
ALTER TABLE coord.run_inputs ENABLE ROW LEVEL SECURITY;
ALTER TABLE coord.run_inputs FORCE ROW LEVEL SECURITY;
ALTER TABLE private.run_acceptances ENABLE ROW LEVEL SECURITY;
ALTER TABLE private.run_acceptances FORCE ROW LEVEL SECURITY;

CREATE POLICY tenant_isolation ON coord.task_plan_revisions
  USING (tenant_id = NULLIF(current_setting('humaux.tenant_id', true), '')::uuid)
  WITH CHECK (tenant_id = NULLIF(current_setting('humaux.tenant_id', true), '')::uuid);
CREATE POLICY tenant_isolation ON coord.candidates
  USING (tenant_id = NULLIF(current_setting('humaux.tenant_id', true), '')::uuid)
  WITH CHECK (tenant_id = NULLIF(current_setting('humaux.tenant_id', true), '')::uuid);
CREATE POLICY tenant_isolation ON coord.candidate_members
  USING (tenant_id = NULLIF(current_setting('humaux.tenant_id', true), '')::uuid)
  WITH CHECK (tenant_id = NULLIF(current_setting('humaux.tenant_id', true), '')::uuid);
CREATE POLICY tenant_isolation ON coord.outputs
  USING (tenant_id = NULLIF(current_setting('humaux.tenant_id', true), '')::uuid)
  WITH CHECK (tenant_id = NULLIF(current_setting('humaux.tenant_id', true), '')::uuid);
CREATE POLICY tenant_isolation ON coord.run_inputs
  USING (tenant_id = NULLIF(current_setting('humaux.tenant_id', true), '')::uuid)
  WITH CHECK (tenant_id = NULLIF(current_setting('humaux.tenant_id', true), '')::uuid);
CREATE POLICY tenant_isolation ON private.run_acceptances
  USING (tenant_id = NULLIF(current_setting('humaux.tenant_id', true), '')::uuid)
  WITH CHECK (tenant_id = NULLIF(current_setting('humaux.tenant_id', true), '')::uuid);

REVOKE ALL ON coord.task_plan_revisions, coord.candidates, coord.candidate_members,
  coord.outputs, coord.run_inputs, private.run_acceptances
  FROM PUBLIC, role_gateway, role_private_worker, role_consolidation_worker,
  role_public_worker, role_retrieval_worker, role_batch_issuer, role_maintenance, role_admin;

GRANT SELECT, INSERT ON coord.task_plan_revisions, coord.candidate_members, coord.outputs,
  coord.run_inputs, private.run_acceptances TO role_gateway;
GRANT SELECT, INSERT ON coord.candidates TO role_gateway;
GRANT UPDATE (sealed_at, members_digest) ON coord.candidates TO role_gateway;
GRANT SELECT ON coord.task_plan_revisions, coord.candidates, coord.candidate_members,
  coord.outputs, coord.run_inputs, private.run_acceptances TO role_maintenance;

COMMENT ON TABLE coord.task_plan_revisions IS
  'ADR-0106 D-A: frozen gate policy for one task revision. KNOWLEDGE backup; retain with the task.';
COMMENT ON TABLE coord.candidates IS
  'ADR-0106 D-B: one sealed candidate per task, plan revision and head SHA or manifest digest. KNOWLEDGE backup.';
COMMENT ON TABLE coord.candidate_members IS
  'ADR-0106 D-B: INPUT/CONTRIBUTOR/OUTPUT/CHILD members; immutable after the candidate seals. KNOWLEDGE backup.';
COMMENT ON TABLE coord.outputs IS
  'ADR-0106 D-B: run outputs bound to a task. task_run_id has no FK because coord.task_runs is EXCLUDED. KNOWLEDGE backup.';
COMMENT ON TABLE coord.run_inputs IS
  'ADR-0106 D-B: run inputs bound to a task. task_run_id has no FK because coord.task_runs is EXCLUDED. KNOWLEDGE backup.';
COMMENT ON TABLE private.run_acceptances IS
  'ADR-0106 D-D / ADR-0080 D-C: the single acceptance store. WAIVED is not a result and never maps to PASS. job_idempotency_key binds the M15 ops.jobs key without an EXCLUDED FK. KNOWLEDGE backup; retain as acceptance proof.';
COMMENT ON COLUMN private.run_acceptances.result IS
  'PASS, FAIL, PENDING or UNKNOWN. WAIVED is not a stored result and never renders as PASS.';
COMMENT ON COLUMN private.run_acceptances.job_idempotency_key IS
  'M15 ops.jobs idempotency key for the acceptance side effect. Unique per tenant.';
COMMENT ON COLUMN private.run_acceptances.revocation_provenance IS
  'ADR-0106 open revoked_at placement: provenance is stored on the acceptance row; runtime roles cannot UPDATE it.';
