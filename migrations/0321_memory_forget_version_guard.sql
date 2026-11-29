-- ADR-0092 D-A / G59-4. Retain the existing owner and EXECUTE ACL (0278).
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
   WHERE tenant_id = v_tenant AND deletion_request_id = p_request_id AND requested_by = v_user
   FOR UPDATE;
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
     AND consumed_at IS NULL AND expires_at > clock_timestamp()
   FOR UPDATE;
  IF NOT FOUND THEN
    RAISE EXCEPTION 'deletion_request_accept: confirmation_binding' USING ERRCODE = 'serialization_failure';
  END IF;

  SELECT array_agg(id ORDER BY id) INTO v_roots FROM control.deletion_targets
   WHERE tenant_id = v_tenant AND request_id = p_request_id
     AND kind = CASE WHEN v_request.scope_kind = 'MEMORY' THEN 'MEMORY' ELSE 'EVIDENCE' END;
  IF v_request.scope_kind = 'MEMORY' THEN
    PERFORM m.memory_id FROM private.memory_records m
     WHERE m.tenant_id = v_tenant AND m.memory_id = ANY(v_roots) ORDER BY m.memory_id FOR UPDATE;
    SELECT array_agg('MEMORY'::text ORDER BY m.memory_id), array_agg(m.memory_id ORDER BY m.memory_id)
      INTO v_kinds, v_ids FROM private.memory_records m
     WHERE m.tenant_id = v_tenant AND m.memory_id = ANY(v_roots);
  ELSE
    PERFORM e.evidence_id FROM private.evidence_objects e
     WHERE e.tenant_id = v_tenant AND e.evidence_id = ANY(v_roots) ORDER BY e.evidence_id FOR UPDATE;
    PERFORM me.memory_id FROM private.memory_evidence me
     WHERE me.evidence_id = ANY(v_roots) ORDER BY me.memory_id, me.evidence_id FOR SHARE;
    SELECT array_agg(t.kind), array_agg(t.id) INTO v_kinds, v_ids
      FROM (SELECT 'EVIDENCE'::text AS kind, e.evidence_id AS id FROM private.evidence_objects e
             WHERE e.tenant_id = v_tenant AND e.evidence_id = ANY(v_roots)
            UNION
            SELECT 'MEMORY'::text, m.memory_id FROM private.memory_records m
              JOIN private.memory_evidence me ON me.memory_id = m.memory_id
             WHERE m.tenant_id = v_tenant AND me.evidence_id = ANY(v_roots)) t;
  END IF;
  v_hash := sha256(convert_to('humaux.deletion.manifest.v1' || chr(10), 'UTF8')
    || coalesce((SELECT string_agg(convert_to(t.kind, 'UTF8') || '\x00'::bytea || uuid_send(t.id), ''::bytea
                                   ORDER BY t.kind COLLATE "C", t.id)
                   FROM unnest(v_kinds, v_ids) AS t(kind, id)), ''::bytea));
  IF v_hash IS DISTINCT FROM v_request.manifest_hash THEN
    RAISE EXCEPTION 'deletion_request_accept: manifest_changed' USING ERRCODE = 'serialization_failure';
  END IF;
  PERFORM m.memory_id FROM private.memory_records m JOIN control.deletion_targets t ON t.id = m.memory_id
   WHERE t.tenant_id = v_tenant AND t.request_id = p_request_id AND t.kind = 'MEMORY'
     AND m.tenant_id = v_tenant ORDER BY m.memory_id FOR UPDATE OF m;

  -- ADR-0092 D-A. The MEMORY root lock serializes with FK KEY SHARE on new incoming edges.
  IF v_request.scope_kind = 'MEMORY' AND (
    EXISTS (SELECT 1 FROM private.memory_records m
             WHERE m.tenant_id = v_tenant AND m.memory_id = ANY(v_roots)
               AND m.superseded_by IS NOT NULL)
    OR EXISTS (SELECT 1 FROM private.memory_records m
                WHERE m.tenant_id = v_tenant AND m.superseded_by = ANY(v_roots))
  ) THEN
    RAISE EXCEPTION 'deletion_request_accept: accept_refused' USING ERRCODE = 'serialization_failure';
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
      p_principal_id, NULL, NULL, NULL, NULL, p_request_id::text || ':' || v_memory::text,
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
