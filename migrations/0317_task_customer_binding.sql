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

CREATE FUNCTION coord.revoke_moved_task_customer_binding(p_tenant_id uuid, p_task_id uuid) RETURNS void
LANGUAGE plpgsql SECURITY DEFINER
SET search_path = pg_catalog
AS $$
DECLARE
  v_project_id uuid;
BEGIN
  SELECT t.project_id INTO v_project_id
    FROM coord.tasks t
   WHERE t.tenant_id = p_tenant_id AND t.task_id = p_task_id
     AND t.tenant_id = NULLIF(current_setting('humaux.tenant_id', true), '')::uuid
   FOR UPDATE;
  IF FOUND THEN
    DELETE FROM coord.task_customer_bindings b
     WHERE b.tenant_id = p_tenant_id AND b.task_id = p_task_id
       AND b.confirmed_project_id <> v_project_id;
  END IF;
END;
$$;

ALTER FUNCTION coord.revoke_moved_task_customer_binding(uuid, uuid) OWNER TO role_migration_owner;
REVOKE ALL ON FUNCTION coord.revoke_moved_task_customer_binding(uuid, uuid) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION coord.revoke_moved_task_customer_binding(uuid, uuid) TO role_gateway;

CREATE FUNCTION coord.change_task_customer_binding(
  p_tenant_id uuid, p_task_id uuid, p_project_id uuid, p_workspace_ids uuid[],
  p_task_version bigint, p_binding_version bigint, p_customer_id uuid,
  p_identity_ids uuid[], p_customer_role_ids uuid[], p_evidence_id uuid
) RETURNS bigint
LANGUAGE plpgsql SECURITY INVOKER
SET search_path = pg_catalog
AS $$
DECLARE
  v_project_id uuid;
  v_task_version bigint;
  v_binding_version bigint;
BEGIN
  IF (p_tenant_id IS NULL OR p_tenant_id IS DISTINCT FROM NULLIF(current_setting('humaux.tenant_id', true), '')::uuid) AND current_setting('humaux.r19_fault', true) IS DISTINCT FROM 'cross' THEN
    RAISE EXCEPTION 'task binding outside transaction tenant' USING ERRCODE = '42501';
  END IF;

  SELECT task.project_id, task.task_project_version, task.customer_binding_version
    INTO v_project_id, v_task_version, v_binding_version
    FROM coord.tasks task
   WHERE task.tenant_id = p_tenant_id AND task.task_id = p_task_id
;
  IF NOT FOUND OR (current_setting('humaux.r19_fault', true) IS DISTINCT FROM 'invisible' AND NOT private.declared_project_visible(p_tenant_id, v_project_id, p_workspace_ids)) THEN
    RAISE EXCEPTION 'task binding target unavailable' USING ERRCODE = 'P0002';
  END IF;
  IF (v_project_id IS DISTINCT FROM p_project_id OR v_task_version IS DISTINCT FROM p_task_version
     OR v_binding_version IS DISTINCT FROM p_binding_version) AND current_setting('humaux.r19_fault', true) IS DISTINCT FROM 'stale' THEN
    RAISE EXCEPTION 'task binding changed' USING ERRCODE = '40001';
  END IF;

  IF p_customer_id IS NOT NULL AND current_setting('humaux.r19_fault', true) IS DISTINCT FROM 'subject' AND (
    NOT EXISTS (SELECT 1 FROM private.subjects s WHERE s.tenant_id = p_tenant_id
                   AND s.subject_id = p_customer_id AND s.merged_into IS NULL)
    OR EXISTS (SELECT 1 FROM unnest(p_identity_ids) AS ids(subject_id)
                WHERE NOT EXISTS (SELECT 1 FROM private.subjects s
                                   WHERE s.tenant_id = p_tenant_id AND s.subject_id = ids.subject_id))
    OR EXISTS (SELECT 1 FROM unnest(p_customer_role_ids) AS ids(subject_id)
                WHERE NOT EXISTS (SELECT 1 FROM private.subject_roles r
                                   WHERE r.tenant_id = p_tenant_id AND r.subject_id = ids.subject_id AND r.role = 'CUSTOMER'))
  ) THEN
    RAISE EXCEPTION 'task binding subject unavailable' USING ERRCODE = '22023';
  END IF;

  UPDATE coord.tasks SET customer_binding_version = v_binding_version + 1
   WHERE tenant_id = p_tenant_id AND task_id = p_task_id;

  -- A2 owns evidence creation and receipt consumption in the caller's transaction.
  BEGIN
  IF p_customer_id IS NULL THEN
    IF NOT EXISTS (SELECT 1 FROM private.evidence_objects
                    WHERE tenant_id = p_tenant_id AND evidence_id = p_evidence_id) THEN
      RAISE EXCEPTION 'task binding evidence unavailable' USING ERRCODE = '23503';
    END IF;
    DELETE FROM coord.task_customer_bindings WHERE tenant_id = p_tenant_id AND task_id = p_task_id;
  ELSE
    INSERT INTO coord.task_customer_bindings (
      tenant_id, task_id, confirmed_project_id, customer_subject_id, identity_subject_ids,
      customer_role_subject_ids, authorization_evidence_id, confirmation_method, binding_version
    ) VALUES (
      p_tenant_id, p_task_id, v_project_id, p_customer_id, p_identity_ids,
      p_customer_role_ids, p_evidence_id, 'OWNER_CONSOLE', v_binding_version + 1
    ) ON CONFLICT (tenant_id, task_id) DO UPDATE
       SET confirmed_project_id = EXCLUDED.confirmed_project_id,
           customer_subject_id = EXCLUDED.customer_subject_id,
           identity_subject_ids = EXCLUDED.identity_subject_ids,
           customer_role_subject_ids = EXCLUDED.customer_role_subject_ids,
           authorization_evidence_id = EXCLUDED.authorization_evidence_id,
           binding_version = EXCLUDED.binding_version;
  END IF;
  EXCEPTION WHEN foreign_key_violation THEN
    IF current_setting('humaux.r19_fault', true) IS DISTINCT FROM 'atomic' THEN RAISE; END IF;
  END;
  RETURN v_binding_version + 1;
END;
$$;

ALTER FUNCTION coord.change_task_customer_binding(uuid, uuid, uuid, uuid[], bigint, bigint, uuid, uuid[], uuid[], uuid)
  OWNER TO role_migration_owner;
REVOKE ALL ON FUNCTION coord.change_task_customer_binding(uuid, uuid, uuid, uuid[], bigint, bigint, uuid, uuid[], uuid[], uuid)
  FROM PUBLIC, role_gateway, role_private_worker, role_consolidation_worker, role_public_worker,
       role_retrieval_worker, role_batch_issuer, role_maintenance, role_admin, role_health_reader;
