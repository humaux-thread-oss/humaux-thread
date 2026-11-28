-- ADR-0141: the runtime can use the confirmation wrapper, not the 0317 storage primitive.
CREATE TABLE coord.customer_binding_receipts (
  tenant_id uuid NOT NULL REFERENCES control.tenants(tenant_id) ON DELETE CASCADE,
  receipt_id uuid NOT NULL DEFAULT gen_random_uuid(),
  owner_user_id uuid NOT NULL,
  session_id uuid NOT NULL,
  intent jsonb NOT NULL CHECK (jsonb_typeof(intent) = 'object'),
  issued_at timestamptz NOT NULL DEFAULT clock_timestamp(),
  expires_at timestamptz NOT NULL CHECK (expires_at > issued_at),
  consumed_at timestamptz,
  evidence_id uuid,
  PRIMARY KEY (tenant_id, receipt_id),
  FOREIGN KEY (tenant_id, evidence_id)
    REFERENCES private.evidence_objects (tenant_id, evidence_id) ON DELETE SET NULL (evidence_id),
  CHECK (consumed_at IS NULL OR consumed_at BETWEEN issued_at AND expires_at),
  CHECK (evidence_id IS NULL OR consumed_at IS NOT NULL)
);

ALTER TABLE coord.customer_binding_receipts OWNER TO role_migration_owner;
ALTER TABLE coord.customer_binding_receipts ENABLE ROW LEVEL SECURITY;
ALTER TABLE coord.customer_binding_receipts FORCE ROW LEVEL SECURITY;
CREATE POLICY tenant_isolation ON coord.customer_binding_receipts
  USING (tenant_id = NULLIF(current_setting('humaux.tenant_id', true), '')::uuid)
  WITH CHECK (tenant_id = NULLIF(current_setting('humaux.tenant_id', true), '')::uuid);
REVOKE ALL ON coord.customer_binding_receipts FROM PUBLIC, role_gateway, role_private_worker,
  role_consolidation_worker, role_public_worker, role_retrieval_worker, role_batch_issuer,
  role_maintenance, role_admin, role_health_reader;

-- Same tenant-rooted walk as R2 and 0317. Sort arrays for exact comparison across snapshots.
CREATE FUNCTION coord.customer_binding_identity(p_tenant uuid, p_customer uuid)
RETURNS TABLE (identity_ids uuid[], role_ids uuid[])
LANGUAGE sql STABLE SET search_path = pg_catalog
AS $$
  WITH RECURSIVE identities(subject_id) AS (
    SELECT subject_id FROM private.subjects
    WHERE tenant_id = p_tenant AND subject_id = p_customer AND merged_into IS NULL
    UNION ALL
    SELECT child.subject_id FROM private.subjects child
    JOIN identities parent ON child.merged_into = parent.subject_id
    WHERE child.tenant_id = p_tenant
  )
  SELECT ARRAY(SELECT subject_id FROM identities ORDER BY subject_id),
         ARRAY(SELECT i.subject_id FROM identities i JOIN private.subject_roles r USING (subject_id)
               WHERE r.tenant_id = p_tenant AND r.role = 'CUSTOMER' ORDER BY i.subject_id);
$$;
ALTER FUNCTION coord.customer_binding_identity(uuid, uuid) OWNER TO role_migration_owner;
REVOKE ALL ON FUNCTION coord.customer_binding_identity(uuid, uuid) FROM PUBLIC;

CREATE FUNCTION coord.customer_binding_confirmation(
  p_user uuid, p_session uuid, p_secret text, p_idle_seconds integer, p_tenant uuid,
  p_request text, p_preview_ttl integer, p_receipt uuid, p_evidence uuid
) RETURNS jsonb
LANGUAGE plpgsql SECURITY DEFINER
SET search_path = pg_catalog
SET humaux.tenant_id = ''
SET humaux.user_id = ''
AS $$
DECLARE
  v_request jsonb;
  v_task_ids uuid[];
  v_customer uuid;
  v_action text;
  v_task uuid;
  v_expected jsonb;
  v_actual jsonb;
  v_tasks jsonb := '[]'::jsonb;
  v_conflicts uuid[] := '{}';
  v_identities uuid[] := '{}';
  v_locked_identities uuid[];
  v_roles uuid[] := '{}';
  v_intent jsonb;
  v_receipt uuid;
  v_expires timestamptz;
  v_now timestamptz;
BEGIN
  IF p_tenant IS NULL OR p_user IS NULL OR p_session IS NULL OR p_idle_seconds IS NULL OR p_idle_seconds <= 0
     OR p_secret IS NULL OR p_secret !~ '^[0-9a-f]{64}$' THEN
    RAISE EXCEPTION 'customer confirmation session unavailable' USING ERRCODE = '42501';
  END IF;
  PERFORM set_config('humaux.tenant_id', p_tenant::text, true);
  PERFORM set_config('humaux.user_id', p_user::text, true);

  PERFORM 1 FROM control.users WHERE user_id = p_user AND state = 'ACTIVE' FOR SHARE;
  IF NOT FOUND THEN
    RAISE EXCEPTION 'customer confirmation session unavailable' USING ERRCODE = '42501';
  END IF;
  PERFORM 1 FROM control.sessions s JOIN control.users u USING (user_id)
   WHERE s.session_id = p_session AND s.user_id = p_user
     AND s.token_hash = sha256(decode(p_secret, 'hex')) AND s.session_epoch = u.security_epoch
     AND s.revoked_at IS NULL AND s.expires_at > clock_timestamp()
     AND s.last_seen_at > clock_timestamp() - make_interval(secs => p_idle_seconds)
   FOR SHARE OF s;
  IF NOT FOUND THEN
    RAISE EXCEPTION 'customer confirmation session unavailable' USING ERRCODE = '42501';
  END IF;
  PERFORM 1 FROM control.memberships m JOIN control.tenants t USING (tenant_id)
   WHERE m.tenant_id = p_tenant AND m.user_id = p_user AND m.state = 'ACTIVE'
     AND m.role = 'OWNER' AND t.state = 'ACTIVE'
   FOR SHARE OF m, t;
  IF NOT FOUND THEN
    RAISE EXCEPTION 'customer confirmation owner unavailable' USING ERRCODE = '42501';
  END IF;

  IF p_request IS NULL OR octet_length(p_request) > 32768 THEN
    RAISE EXCEPTION 'customer confirmation request unavailable' USING ERRCODE = '22023';
  END IF;
  v_request := p_request::jsonb;
  v_customer := (v_request->>'customer_id')::uuid;
  v_action := v_request->>'action';
  IF v_customer IS NULL OR v_action IS NULL OR v_action NOT IN ('bind', 'rebind', 'revoke') THEN
    RAISE EXCEPTION 'customer confirmation action unavailable' USING ERRCODE = '22023';
  END IF;

  IF p_preview_ttl IS NULL THEN
    SELECT receipt_id, expires_at INTO v_receipt, v_expires FROM coord.customer_binding_receipts r
     WHERE r.tenant_id = p_tenant AND r.receipt_id = p_receipt
       AND r.owner_user_id = p_user AND r.session_id = p_session
       AND r.intent = v_request AND r.consumed_at IS NULL AND r.expires_at > clock_timestamp()
     FOR UPDATE;
    IF NOT FOUND THEN
      RETURN jsonb_build_object('status', 'receipt_unavailable');
    END IF;
    SELECT array_agg((item->>'task_id')::uuid ORDER BY item->>'task_id') INTO v_task_ids
      FROM jsonb_array_elements(v_request->'tasks') AS item;
  ELSE
    IF p_preview_ttl < 1 OR p_preview_ttl > 3600 OR p_receipt IS NOT NULL OR p_evidence IS NOT NULL THEN
      RAISE EXCEPTION 'customer confirmation preview unavailable' USING ERRCODE = '22023';
    END IF;
    SELECT array_agg(id::uuid ORDER BY id::uuid) INTO v_task_ids
      FROM jsonb_array_elements_text(v_request->'task_ids') AS id;
  END IF;

  IF v_task_ids IS NULL OR cardinality(v_task_ids) > 32 OR array_position(v_task_ids, NULL) IS NOT NULL
     OR cardinality(v_task_ids) <> (SELECT count(DISTINCT id) FROM unnest(v_task_ids) AS id) THEN
    RAISE EXCEPTION 'customer confirmation task list unavailable' USING ERRCODE = '22023';
  END IF;

  -- Lock every task in ID order before reading its binding. A subsequent statement sees a
  -- move or rebind that committed while the lock was being acquired under READ COMMITTED.
  PERFORM t.task_id FROM coord.tasks t
   WHERE t.tenant_id = p_tenant AND t.task_id = ANY(v_task_ids)
   ORDER BY t.task_id FOR UPDATE;
  FOREACH v_task IN ARRAY v_task_ids LOOP
    SELECT jsonb_build_object(
      'task_id', t.task_id, 'project_id', t.project_id, 'workspace_id', p.workspace_id,
      'expected_customer_id', b.customer_subject_id, 'task_version', t.task_project_version,
      'binding_version', t.customer_binding_version)
    INTO v_actual
    FROM coord.tasks t JOIN private.continuity_projects p USING (tenant_id, project_id)
    JOIN control.workspaces w USING (tenant_id, workspace_id)
    JOIN control.workspace_memberships wm USING (tenant_id, workspace_id)
    LEFT JOIN coord.task_customer_bindings b USING (tenant_id, task_id)
    WHERE t.tenant_id = p_tenant AND t.task_id = v_task AND p.lifecycle_state = 'ACTIVE'
      AND wm.user_id = p_user AND wm.state = 'ACTIVE'
    FOR SHARE OF p, w, wm;

    IF p_preview_ttl IS NULL THEN
      SELECT item INTO v_expected FROM jsonb_array_elements(v_request->'tasks') AS item
       WHERE (item->>'task_id')::uuid = v_task;
    END IF;
    IF v_actual IS NULL
       OR (p_preview_ttl IS NULL AND v_actual IS DISTINCT FROM v_expected)
       OR (v_action = 'bind' AND v_actual->>'expected_customer_id' IS NOT NULL)
       OR (v_action = 'rebind' AND (v_actual->>'expected_customer_id' IS NULL
          OR (v_actual->>'expected_customer_id')::uuid = v_customer))
       OR (v_action = 'revoke' AND (v_actual->>'expected_customer_id')::uuid IS DISTINCT FROM v_customer) THEN
      v_conflicts := array_append(v_conflicts, v_task);
    ELSE
      v_tasks := v_tasks || jsonb_build_array(v_actual);
    END IF;
  END LOOP;
  IF cardinality(v_conflicts) > 0 THEN
    RETURN jsonb_build_object('status', 'conflict', 'tasks', to_jsonb(v_conflicts));
  END IF;

  IF v_action <> 'revoke' THEN
    SELECT identity_ids, role_ids INTO v_identities, v_roles
      FROM coord.customer_binding_identity(p_tenant, v_customer);
    IF p_preview_ttl IS NULL THEN
      -- Parent and role foreign keys serialize additions against these row locks.
      PERFORM s.subject_id FROM private.subjects s
       WHERE s.tenant_id = p_tenant AND s.subject_id = ANY(v_identities)
       ORDER BY s.subject_id FOR UPDATE;
      PERFORM r.subject_id FROM private.subject_roles r
       WHERE r.tenant_id = p_tenant AND r.subject_id = ANY(v_identities) AND r.role = 'CUSTOMER'
       ORDER BY r.subject_id FOR SHARE;
      SELECT identity_ids, role_ids INTO v_locked_identities, v_roles
        FROM coord.customer_binding_identity(p_tenant, v_customer);
      IF v_locked_identities IS DISTINCT FROM v_identities
         OR to_jsonb(v_locked_identities) IS DISTINCT FROM v_request->'identity_ids'
         OR to_jsonb(v_roles) IS DISTINCT FROM v_request->'customer_role_ids' THEN
        RETURN jsonb_build_object('status', 'conflict', 'tasks', to_jsonb(v_task_ids));
      END IF;
    END IF;
    IF cardinality(v_roles) = 0 THEN
      RAISE EXCEPTION 'customer confirmation scope unavailable' USING ERRCODE = '22023';
    END IF;
  END IF;

  IF p_preview_ttl IS NOT NULL THEN
    v_intent := jsonb_build_object('tenant_id', p_tenant, 'action', v_action, 'customer_id', v_customer,
      'identity_ids', v_identities, 'customer_role_ids', v_roles, 'tasks', v_tasks);
    IF octet_length(v_intent::text) > 32768 THEN
      RAISE EXCEPTION 'customer confirmation request unavailable' USING ERRCODE = '22023';
    END IF;
    INSERT INTO coord.customer_binding_receipts (tenant_id, owner_user_id, session_id, intent, expires_at)
    VALUES (p_tenant, p_user, p_session, v_intent, clock_timestamp() + make_interval(secs => p_preview_ttl))
    RETURNING receipt_id, expires_at INTO v_receipt, v_expires;
    RETURN jsonb_build_object('status', 'ready', 'receipt_id', v_receipt,
      'expires', floor(extract(epoch FROM v_expires))::bigint, 'intent', v_intent);
  END IF;

  IF NOT EXISTS (
    SELECT 1 FROM private.evidence_objects e
     WHERE e.tenant_id = p_tenant AND e.evidence_id = p_evidence AND e.origin_class = 'UserConfirmed'
       AND e.origin_principal_id = p_user AND e.visibility_class = 'USER_PRIVATE' AND e.visibility_user_id = p_user
       AND e.payload_sha256 = sha256(convert_to(p_request, 'UTF8'))
  ) THEN
    RAISE EXCEPTION 'customer confirmation Evidence unavailable' USING ERRCODE = '22023';
  END IF;
  v_now := clock_timestamp();
  IF v_now >= v_expires THEN
    RETURN jsonb_build_object('status', 'receipt_unavailable');
  END IF;
  UPDATE coord.customer_binding_receipts
     SET consumed_at = v_now, evidence_id = p_evidence
   WHERE tenant_id = p_tenant AND receipt_id = v_receipt;

  FOR v_actual IN SELECT item FROM jsonb_array_elements(v_tasks) AS item LOOP
    PERFORM coord.change_task_customer_binding(
      p_tenant, (v_actual->>'task_id')::uuid, (v_actual->>'project_id')::uuid,
      ARRAY[(v_actual->>'workspace_id')::uuid],
      (v_actual->>'task_version')::bigint, (v_actual->>'binding_version')::bigint,
      CASE WHEN v_action = 'revoke' THEN NULL ELSE v_customer END,
      v_identities, v_roles, p_evidence
    );
  END LOOP;
  RETURN jsonb_build_object('status', 'applied');
END;
$$;

ALTER FUNCTION coord.customer_binding_confirmation(uuid, uuid, text, integer, uuid, text, integer, uuid, uuid)
  OWNER TO role_migration_owner;
REVOKE ALL ON FUNCTION coord.customer_binding_confirmation(uuid, uuid, text, integer, uuid, text, integer, uuid, uuid)
  FROM PUBLIC, role_private_worker, role_consolidation_worker, role_public_worker, role_retrieval_worker,
       role_batch_issuer, role_maintenance, role_admin, role_health_reader;
GRANT EXECUTE ON FUNCTION coord.customer_binding_confirmation(uuid, uuid, text, integer, uuid, text, integer, uuid, uuid)
  TO role_gateway;
