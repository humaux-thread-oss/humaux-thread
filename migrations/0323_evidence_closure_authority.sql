-- ADR-0092 D-D: authorize private originals while preserving the separate shared-original HOLD.
ALTER TABLE control.deletion_targets
  ADD COLUMN erasure_principal_id uuid,
  ADD CONSTRAINT deletion_targets_erasure_principal_evidence_only
    CHECK (erasure_principal_id IS NULL OR kind = 'EVIDENCE');

ALTER TABLE control.deletion_requests
  ADD COLUMN erasure_confirmation_issued boolean NOT NULL DEFAULT false,
  ADD CONSTRAINT deletion_requests_erasure_confirmation_scope
    CHECK (NOT erasure_confirmation_issued OR scope_kind = 'EVIDENCE_CLOSURE');

CREATE INDEX confirm_tokens_open_erasure_idx
  ON control.confirm_tokens (tenant_id, user_id, target_id, request_sha256, expires_at)
  WHERE operation = 'memory.forget' AND successor_id IS NULL AND consumed_at IS NULL;

CREATE FUNCTION private.evidence_closure_memory_visible(
  p_tenant uuid, p_memory uuid, p_user uuid, p_workspaces uuid[]
) RETURNS boolean
LANGUAGE sql STABLE
SET search_path = pg_catalog, pg_temp
AS $$
  SELECT EXISTS (
    SELECT 1 FROM private.memory_records m
     WHERE m.tenant_id = p_tenant AND m.memory_id = p_memory
       AND private.visibility_allowed(m.visibility_class, true, m.visibility_user_id = p_user,
             m.visibility_workspace_id = ANY(p_workspaces) AND EXISTS (
               SELECT 1 FROM control.workspace_memberships wm
                WHERE wm.tenant_id = p_tenant AND wm.workspace_id = m.visibility_workspace_id
                  AND wm.user_id = p_user AND wm.state = 'ACTIVE'))
       AND private.memory_subject_visibility_ok(p_tenant, p_memory)
       AND EXISTS (SELECT 1 FROM private.memory_evidence me WHERE me.memory_id = p_memory)
       AND NOT EXISTS (
         SELECT 1 FROM private.memory_evidence me
           LEFT JOIN private.evidence_objects e ON e.tenant_id = p_tenant AND e.evidence_id = me.evidence_id
          WHERE me.memory_id = p_memory
            AND (e.evidence_id IS NULL OR e.data_class = 'SECRET_MATERIAL' OR NOT coalesce(
              private.visibility_allowed(e.visibility_class, true, e.visibility_user_id = p_user,
                                         e.visibility_workspace_id = ANY(p_workspaces)), false)))
  );
$$;
ALTER FUNCTION private.evidence_closure_memory_visible(uuid,uuid,uuid,uuid[]) OWNER TO role_migration_owner;
REVOKE ALL ON FUNCTION private.evidence_closure_memory_visible(uuid,uuid,uuid,uuid[]) FROM PUBLIC;

-- Keep issuance evidence across the token sweep and serialize mint with retirement of an open request.
CREATE FUNCTION control.track_erasure_confirmation_mint() RETURNS trigger
LANGUAGE plpgsql SECURITY DEFINER
SET search_path = pg_catalog, pg_temp
AS $$
DECLARE
  v_request control.deletion_requests%ROWTYPE;
BEGIN
  SELECT r.* INTO v_request FROM control.deletion_requests r
   WHERE r.tenant_id = NEW.tenant_id AND r.requested_by = NEW.user_id
     AND r.deletion_request_id = NEW.target_id AND r.scope_kind = 'EVIDENCE_CLOSURE'
     AND NEW.request_sha256 = sha256(convert_to('humaux.deletion.confirm.v1' || chr(10) || r.scope_kind, 'UTF8')
                                     || '\x00'::bytea || r.manifest_hash)
   FOR UPDATE;
  IF FOUND THEN
    IF v_request.state <> 'REQUESTED' OR v_request.logical_deleted_at IS NOT NULL THEN
      RAISE EXCEPTION 'deletion_request_freeze: request_not_open' USING ERRCODE = 'serialization_failure';
    END IF;
    IF NOT v_request.erasure_confirmation_issued THEN
      UPDATE control.deletion_requests SET erasure_confirmation_issued = true
       WHERE tenant_id = NEW.tenant_id AND deletion_request_id = NEW.target_id;
    END IF;
  END IF;
  RETURN NEW;
END;
$$;
ALTER FUNCTION control.track_erasure_confirmation_mint() OWNER TO role_migration_owner;
REVOKE ALL ON FUNCTION control.track_erasure_confirmation_mint() FROM PUBLIC;
CREATE TRIGGER confirm_tokens_erasure_mint
  BEFORE INSERT ON control.confirm_tokens
  FOR EACH ROW WHEN (NEW.operation = 'memory.forget' AND NEW.successor_id IS NULL)
  EXECUTE FUNCTION control.track_erasure_confirmation_mint();

CREATE OR REPLACE FUNCTION control.deletion_request_freeze(
  p_tenant_id  uuid,
  p_scope_kind text,
  p_roots      uuid[]
) RETURNS uuid
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = pg_catalog, pg_temp
AS $$
DECLARE
  v_user       uuid := NULLIF(current_setting('humaux.user_id', true), '')::uuid;
  v_principal  uuid;
  v_workspaces uuid[];
  v_root_count integer;
  v_roots      uuid[];
  v_kinds      text[];
  v_ids        uuid[];
  v_hash       bytea;
  v_intent     bytea;
  v_request_id uuid;
  v_open       control.deletion_requests%ROWTYPE;
BEGIN
  IF p_tenant_id IS DISTINCT FROM NULLIF(current_setting('humaux.tenant_id', true), '')::uuid THEN
    RAISE EXCEPTION 'deletion_request_freeze: tenant argument differs from the session tenant (§6.2)'
      USING ERRCODE = 'insufficient_privilege';
  END IF;
  IF v_user IS NULL OR v_user = '00000000-0000-0000-0000-000000000000'::uuid THEN
    RAISE EXCEPTION 'deletion_request_freeze: the session carries no user (humaux.user_id; requested_by comes from the session)'
      USING ERRCODE = 'insufficient_privilege';
  END IF;
  IF p_scope_kind IS NULL OR p_scope_kind NOT IN ('MEMORY', 'EVIDENCE_CLOSURE') THEN
    RAISE EXCEPTION 'deletion_request_freeze: scope % has no closure fn yet', p_scope_kind
      USING ERRCODE = 'invalid_parameter_value';
  END IF;
  IF p_roots IS NULL OR array_position(p_roots, NULL) IS NOT NULL THEN
    RAISE EXCEPTION 'deletion_request_freeze: roots must be a non-null list of ids'
      USING ERRCODE = 'invalid_parameter_value';
  END IF;
  v_roots := ARRAY(SELECT DISTINCT r FROM unnest(p_roots) AS r ORDER BY r);
  IF coalesce(cardinality(v_roots), 0) = 0 OR (p_scope_kind = 'MEMORY' AND cardinality(v_roots) <> 1) THEN
    RAISE EXCEPTION 'deletion_request_freeze: MEMORY takes exactly one root, EVIDENCE_CLOSURE at least one'
      USING ERRCODE = 'invalid_parameter_value';
  END IF;

  IF p_scope_kind = 'MEMORY' THEN
    IF NOT EXISTS (
      SELECT 1 FROM private.memory_records m
       WHERE m.tenant_id = p_tenant_id AND m.memory_id = v_roots[1]
         AND EXISTS (SELECT 1 FROM private.memory_evidence me WHERE me.memory_id = m.memory_id)
         AND NOT EXISTS (
           SELECT 1 FROM private.memory_evidence me
             LEFT JOIN private.evidence_objects eo
               ON eo.evidence_id = me.evidence_id AND eo.tenant_id = p_tenant_id
            WHERE me.memory_id = m.memory_id AND eo.evidence_id IS NULL)
    ) THEN
      RAISE EXCEPTION 'deletion_request_freeze: NOT_FOUND root_unreadable' USING ERRCODE = 'no_data_found';
    END IF;
    v_kinds := ARRAY['MEMORY'];
    v_ids := v_roots;
  ELSE
    PERFORM e.evidence_id FROM private.evidence_objects e
     WHERE e.tenant_id = p_tenant_id AND e.evidence_id = ANY(v_roots)
     ORDER BY e.evidence_id FOR SHARE;
    GET DIAGNOSTICS v_root_count = ROW_COUNT;
    IF v_root_count <> cardinality(v_roots) THEN
      RAISE EXCEPTION 'deletion_request_freeze: NOT_FOUND root_unreadable' USING ERRCODE = 'no_data_found';
    END IF;
    IF EXISTS (
      SELECT 1 FROM private.evidence_objects e
       WHERE e.tenant_id = p_tenant_id AND e.evidence_id = ANY(v_roots)
         AND e.visibility_class <> 'USER_PRIVATE'
    ) THEN
      RAISE EXCEPTION 'deletion_request_freeze: scope_held' USING ERRCODE = 'P0001';
    END IF;

    v_principal := NULLIF(current_setting('humaux.principal_id', true), '')::uuid;
    IF v_principal IS NULL OR v_principal = '00000000-0000-0000-0000-000000000000'::uuid
       OR EXISTS (
         SELECT 1 FROM unnest(v_roots) AS r(id)
          WHERE NOT EXISTS (
            SELECT 1 FROM private.evidence_objects e
             WHERE e.tenant_id = p_tenant_id AND e.evidence_id = r.id
               AND e.visibility_class = 'USER_PRIVATE' AND e.visibility_user_id = v_user
               AND e.origin_principal_id = v_principal
          )
       ) THEN
      RAISE EXCEPTION 'deletion_request_freeze: scope_unproved' USING ERRCODE = 'insufficient_privilege';
    END IF;

    v_workspaces := NULLIF(current_setting('humaux.erasure_workspace_ids', true), '')::uuid[];
    IF v_workspaces IS NULL THEN
      SELECT ARRAY[k.workspace_id] INTO v_workspaces FROM control.api_keys k
       WHERE k.tenant_id = p_tenant_id AND k.user_id = v_user AND k.api_key_id = v_principal AND k.status = 'ACTIVE';
      v_workspaces := coalesce(v_workspaces, ARRAY[]::uuid[]);
    END IF;
    SELECT array_agg(t.kind), array_agg(t.id) INTO v_kinds, v_ids
      FROM (SELECT 'EVIDENCE'::text AS kind, r AS id FROM unnest(v_roots) AS r
            UNION
            SELECT 'MEMORY'::text, me.memory_id
              FROM private.memory_evidence me
              JOIN private.memory_records m ON m.memory_id = me.memory_id AND m.tenant_id = p_tenant_id
             WHERE me.evidence_id = ANY (v_roots)
               AND private.evidence_closure_memory_visible(p_tenant_id, m.memory_id, v_user, v_workspaces)) t;
  END IF;

  v_hash := sha256(
    convert_to('humaux.deletion.manifest.v1' || chr(10), 'UTF8')
    || coalesce((SELECT string_agg(convert_to(t.kind, 'UTF8') || '\x00'::bytea || uuid_send(t.id), ''::bytea
                                   ORDER BY t.kind COLLATE "C", t.id)
                   FROM unnest(v_kinds, v_ids) AS t(kind, id)), ''::bytea));

  INSERT INTO control.deletion_requests (tenant_id, scope_kind, scope_id, requested_by, manifest_hash)
  VALUES (p_tenant_id, p_scope_kind, v_roots[1], v_user, v_hash)
  ON CONFLICT (tenant_id, scope_kind, scope_id, requested_by, manifest_hash) WHERE state = 'REQUESTED' DO NOTHING
  RETURNING deletion_request_id INTO v_request_id;

  IF v_request_id IS NULL THEN
    SELECT r.deletion_request_id INTO v_request_id
      FROM control.deletion_requests r
     WHERE r.tenant_id = p_tenant_id AND r.scope_kind = p_scope_kind AND r.scope_id = v_roots[1]
       AND r.requested_by = v_user AND r.manifest_hash = v_hash AND r.state = 'REQUESTED';
    IF v_request_id IS NULL THEN
      RAISE EXCEPTION 'deletion_request_freeze: the open request moved on while freezing, retry'
        USING ERRCODE = 'serialization_failure';
    END IF;
    IF p_scope_kind = 'MEMORY' THEN
      RETURN v_request_id;
    END IF;

    SELECT r.* INTO v_open FROM control.deletion_requests r
     WHERE r.tenant_id = p_tenant_id AND r.deletion_request_id = v_request_id AND r.state = 'REQUESTED'
     FOR UPDATE;
    IF NOT FOUND THEN
      RAISE EXCEPTION 'deletion_request_freeze: the open request moved on while freezing, retry'
        USING ERRCODE = 'serialization_failure';
    END IF;
    v_intent := sha256(convert_to('humaux.deletion.confirm.v1' || chr(10) || p_scope_kind, 'UTF8')
                       || '\x00'::bytea || v_hash);
    IF v_open.logical_deleted_at IS NULL AND (
      EXISTS (
        SELECT 1 FROM control.deletion_targets t
         WHERE t.tenant_id = p_tenant_id AND t.request_id = v_request_id AND t.kind = 'EVIDENCE'
           AND t.erasure_principal_id IS NULL
      ) OR (v_open.erasure_confirmation_issued AND NOT EXISTS (
        SELECT 1 FROM control.confirm_tokens t
         WHERE t.tenant_id = p_tenant_id AND t.user_id = v_user AND t.target_id = v_request_id
           AND t.operation = 'memory.forget' AND t.successor_id IS NULL AND t.workspace_id IS NOT NULL
           AND t.request_sha256 = v_intent AND t.consumed_at IS NULL AND t.expires_at > clock_timestamp()
      ))
    ) THEN
      UPDATE control.deletion_requests
         SET state = 'FAILED', completed_at = clock_timestamp(), updated_at = clock_timestamp()
       WHERE tenant_id = p_tenant_id AND deletion_request_id = v_request_id;
      INSERT INTO control.deletion_requests (tenant_id, scope_kind, scope_id, requested_by, manifest_hash)
      VALUES (p_tenant_id, p_scope_kind, v_roots[1], v_user, v_hash)
      RETURNING deletion_request_id INTO v_request_id;
    ELSIF EXISTS (
      SELECT 1 FROM control.deletion_targets t
       WHERE t.tenant_id = p_tenant_id AND t.request_id = v_request_id AND t.kind = 'EVIDENCE'
         AND t.erasure_principal_id IS DISTINCT FROM v_principal
    ) THEN
      RAISE EXCEPTION 'deletion_request_freeze: scope_unproved' USING ERRCODE = 'insufficient_privilege';
    ELSE
      RETURN v_request_id;
    END IF;
  END IF;

  INSERT INTO control.deletion_targets (request_id, tenant_id, kind, id, erasure_principal_id)
  SELECT v_request_id, p_tenant_id, t.kind, t.id,
         CASE WHEN t.kind = 'EVIDENCE' THEN v_principal END
    FROM unnest(v_kinds, v_ids) AS t(kind, id);

  RETURN v_request_id;
END;
$$;

CREATE OR REPLACE FUNCTION control.deletion_request_accept(
  p_request_id uuid, p_nonce_sha256 bytea, p_operation text, p_request_sha256 bytea,
  p_workspace_id uuid, p_principal_id uuid
) RETURNS void
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = pg_catalog, pg_temp
AS $$
DECLARE
  v_tenant uuid := NULLIF(current_setting('humaux.tenant_id', true), '')::uuid;
  v_user uuid := NULLIF(current_setting('humaux.user_id', true), '')::uuid;
  v_request control.deletion_requests%ROWTYPE;
  v_token uuid;
  v_roots uuid[];
  v_kinds text[];
  v_ids uuid[];
  v_hash bytea;
  v_intent bytea;
  v_memory uuid;
  v_event uuid;
BEGIN
  IF v_tenant IS NULL OR v_user IS NULL OR v_user = '00000000-0000-0000-0000-000000000000'::uuid THEN
    RAISE EXCEPTION 'deletion_request_accept: no_session_identity' USING ERRCODE = 'insufficient_privilege';
  END IF;
  PERFORM control.assert_write_scope(p_principal_id, p_workspace_id);
  SELECT * INTO v_request FROM control.deletion_requests
   WHERE tenant_id = v_tenant AND deletion_request_id = p_request_id AND requested_by = v_user;
  IF NOT FOUND THEN
    RAISE EXCEPTION 'deletion_request_accept: request_missing' USING ERRCODE = 'no_data_found';
  END IF;
  IF v_request.state <> 'REQUESTED' OR v_request.logical_deleted_at IS NOT NULL
     OR v_request.scope_kind NOT IN ('MEMORY', 'EVIDENCE_CLOSURE') THEN
    RAISE EXCEPTION 'deletion_request_accept: request_not_open' USING ERRCODE = 'serialization_failure';
  END IF;
  v_intent := sha256(convert_to('humaux.deletion.confirm.v1' || chr(10) || v_request.scope_kind, 'UTF8')
                     || '\x00'::bytea || v_request.manifest_hash);
  IF p_operation IS DISTINCT FROM 'memory.forget' OR p_request_sha256 IS DISTINCT FROM v_intent THEN
    RAISE EXCEPTION 'deletion_request_accept: confirmation_binding' USING ERRCODE = 'serialization_failure';
  END IF;
  SELECT confirm_token_id INTO v_token FROM control.confirm_tokens
   WHERE tenant_id = v_tenant AND user_id = v_user AND nonce_sha256 = p_nonce_sha256
     AND operation = p_operation AND target_id = p_request_id AND successor_id IS NULL
     AND workspace_id = p_workspace_id AND request_sha256 = v_intent
     AND consumed_at IS NULL AND expires_at > clock_timestamp();
  IF NOT FOUND THEN
    RAISE EXCEPTION 'deletion_request_accept: confirmation_binding' USING ERRCODE = 'serialization_failure';
  END IF;

  -- Match freeze's root-before-request lock order without letting an invalid token lock a root.
  IF v_request.scope_kind = 'EVIDENCE_CLOSURE' THEN
    SELECT array_agg(id ORDER BY id) INTO v_roots FROM control.deletion_targets
     WHERE tenant_id = v_tenant AND request_id = p_request_id AND kind = 'EVIDENCE';
    PERFORM e.evidence_id FROM private.evidence_objects e
     WHERE e.tenant_id = v_tenant AND e.evidence_id = ANY(v_roots) ORDER BY e.evidence_id FOR UPDATE;
  END IF;
  PERFORM r.deletion_request_id FROM control.deletion_requests r
   WHERE r.tenant_id = v_tenant AND r.deletion_request_id = p_request_id AND r.requested_by = v_user
     AND r.state = 'REQUESTED' AND r.logical_deleted_at IS NULL
     AND r.scope_kind = v_request.scope_kind AND r.manifest_hash = v_request.manifest_hash
   FOR UPDATE;
  IF NOT FOUND THEN
    RAISE EXCEPTION 'deletion_request_accept: request_not_open' USING ERRCODE = 'serialization_failure';
  END IF;
  PERFORM t.confirm_token_id FROM control.confirm_tokens t
   WHERE t.tenant_id = v_tenant AND t.confirm_token_id = v_token
     AND t.consumed_at IS NULL AND t.expires_at > clock_timestamp()
   FOR UPDATE;
  IF NOT FOUND THEN
    RAISE EXCEPTION 'deletion_request_accept: confirmation_binding' USING ERRCODE = 'serialization_failure';
  END IF;

  IF v_request.scope_kind = 'MEMORY' THEN
    SELECT array_agg(id ORDER BY id) INTO v_roots FROM control.deletion_targets
     WHERE tenant_id = v_tenant AND request_id = p_request_id AND kind = 'MEMORY';
    PERFORM m.memory_id FROM private.memory_records m
     WHERE m.tenant_id = v_tenant AND m.memory_id = ANY(v_roots) ORDER BY m.memory_id FOR UPDATE;
    SELECT array_agg('MEMORY'::text ORDER BY m.memory_id), array_agg(m.memory_id ORDER BY m.memory_id)
      INTO v_kinds, v_ids FROM private.memory_records m
     WHERE m.tenant_id = v_tenant AND m.memory_id = ANY(v_roots);
  ELSE
    IF COALESCE(cardinality(v_roots), 0) = 0 OR EXISTS (
      SELECT 1 FROM control.deletion_targets t
       WHERE t.tenant_id = v_tenant AND t.request_id = p_request_id AND t.kind = 'EVIDENCE'
         AND t.erasure_principal_id IS DISTINCT FROM p_principal_id
    ) OR EXISTS (
      SELECT 1 FROM unnest(v_roots) AS r(id)
       WHERE NOT EXISTS (
         SELECT 1 FROM private.evidence_objects e
          WHERE e.tenant_id = v_tenant AND e.evidence_id = r.id
            AND e.visibility_class = 'USER_PRIVATE' AND e.visibility_user_id = v_user
            AND e.origin_principal_id = p_principal_id
       )
    ) THEN
      RAISE EXCEPTION 'deletion_request_accept: accept_refused' USING ERRCODE = 'serialization_failure';
    END IF;
    PERFORM m.memory_id FROM private.memory_records m
     WHERE m.tenant_id = v_tenant
       AND EXISTS (SELECT 1 FROM private.memory_evidence me
                    WHERE me.memory_id = m.memory_id AND me.evidence_id = ANY(v_roots))
       AND private.evidence_closure_memory_visible(v_tenant, m.memory_id, v_user, ARRAY[p_workspace_id])
     ORDER BY m.memory_id FOR UPDATE;
    PERFORM me.memory_id FROM private.memory_evidence me
     WHERE me.evidence_id = ANY(v_roots)
       AND private.evidence_closure_memory_visible(v_tenant, me.memory_id, v_user, ARRAY[p_workspace_id])
     ORDER BY me.memory_id, me.evidence_id FOR SHARE;
    SELECT array_agg(t.kind), array_agg(t.id) INTO v_kinds, v_ids
      FROM (SELECT 'EVIDENCE'::text AS kind, e.evidence_id AS id FROM private.evidence_objects e
             WHERE e.tenant_id = v_tenant AND e.evidence_id = ANY(v_roots)
            UNION
            SELECT 'MEMORY'::text, m.memory_id FROM private.memory_records m
              JOIN private.memory_evidence me ON me.memory_id = m.memory_id
             WHERE m.tenant_id = v_tenant AND me.evidence_id = ANY(v_roots)
               AND private.evidence_closure_memory_visible(v_tenant, m.memory_id, v_user, ARRAY[p_workspace_id])) t;
  END IF;
  v_hash := sha256(convert_to('humaux.deletion.manifest.v1' || chr(10), 'UTF8')
    || coalesce((SELECT string_agg(convert_to(t.kind, 'UTF8') || '\x00'::bytea || uuid_send(t.id), ''::bytea
                                   ORDER BY t.kind COLLATE "C", t.id)
                   FROM unnest(v_kinds, v_ids) AS t(kind, id)), ''::bytea));
  IF v_hash IS DISTINCT FROM v_request.manifest_hash THEN
    RAISE EXCEPTION 'deletion_request_accept: manifest_changed' USING ERRCODE = 'serialization_failure';
  END IF;
  -- ADR-0092 D-A. The MEMORY root lock serializes with the successor trigger's KEY SHARE on new incoming edges.
  IF v_request.scope_kind = 'MEMORY' AND (
    EXISTS (SELECT 1 FROM private.memory_records m
             WHERE m.tenant_id = v_tenant AND m.memory_id = ANY(v_roots)
               AND m.superseded_by IS NOT NULL)
    OR EXISTS (SELECT 1 FROM private.memory_records m
                WHERE m.tenant_id = v_tenant AND m.superseded_by = ANY(v_roots))
  ) THEN
    RAISE EXCEPTION 'deletion_request_accept: accept_refused' USING ERRCODE = 'serialization_failure';
  END IF;

  IF v_request.scope_kind = 'EVIDENCE_CLOSURE' THEN
    IF EXISTS (
      SELECT 1 FROM private.memory_records m
      JOIN control.deletion_targets t ON t.tenant_id = m.tenant_id AND t.id = m.memory_id
       WHERE t.tenant_id = v_tenant AND t.request_id = p_request_id
         AND t.kind = 'MEMORY' AND m.status = 'superseded'
    ) OR EXISTS (
      SELECT 1 FROM private.memory_records m
      JOIN control.deletion_targets t ON t.tenant_id = m.tenant_id AND t.id = m.superseded_by
       WHERE t.tenant_id = v_tenant AND t.request_id = p_request_id AND t.kind = 'MEMORY'
         AND private.evidence_closure_memory_visible(v_tenant, m.memory_id, v_user, ARRAY[p_workspace_id])
    ) THEN
      RAISE EXCEPTION 'deletion_request_accept: accept_refused' USING ERRCODE = 'serialization_failure';
    END IF;
  END IF;

  UPDATE control.confirm_tokens SET consumed_at = clock_timestamp() WHERE confirm_token_id = v_token;
  UPDATE projection.stream_log s SET state = 'TOMBSTONED'
   WHERE s.tenant_id = v_tenant AND s.state <> 'TOMBSTONED'
     AND NOT EXISTS (SELECT 1 FROM projection.rebuild_tickets rt
                      WHERE (rt.tenant_id,rt.scope_kind,rt.scope_id,rt.domain,rt.projection_kind,rt.projection_version,rt.stream_seq)
                          = (s.tenant_id,s.scope_kind,s.scope_id,s.domain,s.projection_kind,s.projection_version,s.stream_seq))
     AND EXISTS (SELECT 1 FROM ops.outbox o JOIN control.deletion_targets t ON t.id = o.evidence_id
                  WHERE o.tenant_id = v_tenant AND o.commit_seq = s.commit_seq
                    AND t.tenant_id = v_tenant AND t.request_id = p_request_id AND t.kind = 'EVIDENCE');
  FOR v_memory IN SELECT id FROM control.deletion_targets
   WHERE tenant_id = v_tenant AND request_id = p_request_id AND kind = 'MEMORY' ORDER BY id
  LOOP
    v_event := ops.append_memory_lifecycle(v_tenant, 'MEMORY', v_memory, 'TOMBSTONE', 'USER_DELETE',
      p_principal_id, NULL, NULL, NULL, NULL, p_request_id::text || CASE WHEN v_request.scope_kind = 'MEMORY'
        THEN ':edgeless:' ELSE ':' END || v_memory::text,
      encode(v_intent, 'hex'), NULL, NULL);
    IF v_event IS NULL THEN
      RAISE EXCEPTION 'deletion_request_accept: lifecycle_conflict' USING ERRCODE = 'serialization_failure';
    END IF;
    UPDATE private.memory_records SET status = 'revoked', superseded_by = NULL, lifecycle_head_event_id = v_event
     WHERE tenant_id = v_tenant AND memory_id = v_memory;
  END LOOP;
  UPDATE control.deletion_requests SET confirm_token_id = v_token, logical_deleted_at = clock_timestamp()
   WHERE tenant_id = v_tenant AND deletion_request_id = p_request_id;
END;
$$;
