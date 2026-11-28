-- ADR-0141: retain versions after revocation so moving away and back cannot restore old intent.
ALTER TABLE coord.tasks
  ADD COLUMN task_project_version bigint NOT NULL DEFAULT 0 CHECK (task_project_version >= 0),
  ADD COLUMN customer_binding_version bigint NOT NULL DEFAULT 0 CHECK (customer_binding_version >= 0);

CREATE TYPE coord.task_customer_binding_method AS ENUM ('OWNER_CONSOLE');
ALTER TYPE coord.task_customer_binding_method OWNER TO role_migration_owner;
REVOKE ALL ON TYPE coord.task_customer_binding_method FROM PUBLIC;

CREATE TABLE coord.task_customer_bindings (
  tenant_id uuid NOT NULL,
  task_id uuid NOT NULL,
  confirmed_project_id uuid NOT NULL,
  customer_subject_id uuid NOT NULL,
  identity_subject_ids uuid[] NOT NULL,
  customer_role_subject_ids uuid[] NOT NULL,
  authorization_evidence_id uuid NOT NULL,
  confirmation_method coord.task_customer_binding_method NOT NULL,
  binding_version bigint NOT NULL CHECK (binding_version > 0),
  PRIMARY KEY (tenant_id, task_id),
  FOREIGN KEY (tenant_id, task_id) REFERENCES coord.tasks (tenant_id, task_id) ON DELETE CASCADE,
  FOREIGN KEY (tenant_id, confirmed_project_id)
    REFERENCES private.continuity_projects (tenant_id, project_id) ON DELETE CASCADE,
  FOREIGN KEY (tenant_id, customer_subject_id)
    REFERENCES private.subjects (tenant_id, subject_id) ON DELETE CASCADE,
  FOREIGN KEY (tenant_id, authorization_evidence_id)
    REFERENCES private.evidence_objects (tenant_id, evidence_id) ON DELETE CASCADE,
  CHECK (identity_subject_ids @> ARRAY[customer_subject_id]
     AND cardinality(customer_role_subject_ids) > 0
     AND identity_subject_ids @> customer_role_subject_ids
     AND array_position(identity_subject_ids, NULL) IS NULL
     AND array_position(customer_role_subject_ids, NULL) IS NULL)
);

CREATE INDEX task_customer_bindings_project_idx
  ON coord.task_customer_bindings (tenant_id, confirmed_project_id);
CREATE INDEX task_customer_bindings_subject_idx
  ON coord.task_customer_bindings (tenant_id, customer_subject_id);
CREATE INDEX task_customer_bindings_evidence_idx
  ON coord.task_customer_bindings (tenant_id, authorization_evidence_id);

ALTER TABLE coord.task_customer_bindings OWNER TO role_migration_owner;
ALTER TABLE coord.task_customer_bindings ENABLE ROW LEVEL SECURITY;
ALTER TABLE coord.task_customer_bindings FORCE ROW LEVEL SECURITY;
CREATE POLICY tenant_isolation ON coord.task_customer_bindings
  USING (tenant_id = NULLIF(current_setting('humaux.tenant_id', true), '')::uuid)
  WITH CHECK (tenant_id = NULLIF(current_setting('humaux.tenant_id', true), '')::uuid);

REVOKE ALL ON coord.task_customer_bindings FROM PUBLIC, role_gateway, role_private_worker,
  role_consolidation_worker, role_public_worker, role_retrieval_worker,
  role_batch_issuer, role_maintenance, role_admin;
GRANT SELECT ON coord.task_customer_bindings TO role_gateway;

CREATE FUNCTION coord.revoke_task_customer_binding_on_move() RETURNS trigger
LANGUAGE plpgsql SECURITY DEFINER
SET search_path = pg_catalog
SET humaux.tenant_id = ''
AS $$
BEGIN
  PERFORM set_config('humaux.tenant_id', OLD.tenant_id::text, true);
  DELETE FROM coord.task_customer_bindings
   WHERE tenant_id = OLD.tenant_id AND task_id = OLD.task_id;
  RETURN NULL;
END;
$$;

ALTER FUNCTION coord.revoke_task_customer_binding_on_move() OWNER TO role_migration_owner;
REVOKE ALL ON FUNCTION coord.revoke_task_customer_binding_on_move() FROM PUBLIC;

CREATE TRIGGER task_customer_binding_project_move
  AFTER UPDATE OF project_id ON coord.tasks
  FOR EACH ROW WHEN (OLD.project_id IS DISTINCT FROM NEW.project_id)
  EXECUTE FUNCTION coord.revoke_task_customer_binding_on_move();
