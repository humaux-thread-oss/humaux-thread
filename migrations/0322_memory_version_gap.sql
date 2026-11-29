-- ADR-0092 D-A: keep an identity behind each version pointer, even when its payload is erased.
CREATE TABLE private.memory_version_anchors (
    tenant_id uuid NOT NULL REFERENCES control.tenants(tenant_id) ON DELETE CASCADE,
    memory_id uuid NOT NULL,
    original_successor_id uuid,
    live_derivation_identity bytea CHECK (octet_length(live_derivation_identity) = 32),
    erased_derivation_identity bytea CHECK (octet_length(erased_derivation_identity) = 32),
    live_memory_id uuid GENERATED ALWAYS AS (
        CASE WHEN erased_derivation_identity IS NULL THEN memory_id END
    ) STORED,
    PRIMARY KEY (tenant_id, memory_id),
    UNIQUE (memory_id),
    CHECK (original_successor_id IS NULL OR erased_derivation_identity IS NOT NULL),
    CHECK (live_derivation_identity IS NULL OR erased_derivation_identity IS NULL)
);
INSERT INTO private.memory_version_anchors (tenant_id, memory_id)
SELECT tenant_id, memory_id FROM private.memory_records;
ALTER TABLE private.memory_version_anchors OWNER TO role_migration_owner;
ALTER TABLE private.memory_version_anchors ENABLE ROW LEVEL SECURITY;
ALTER TABLE private.memory_version_anchors FORCE ROW LEVEL SECURITY;
CREATE POLICY memory_version_anchors_owner ON private.memory_version_anchors
    TO role_migration_owner
    USING (tenant_id = NULLIF(current_setting('humaux.tenant_id', true), '')::uuid)
    WITH CHECK (tenant_id = NULLIF(current_setting('humaux.tenant_id', true), '')::uuid);
REVOKE ALL ON private.memory_version_anchors FROM PUBLIC, role_gateway, role_private_worker,
    role_consolidation_worker, role_public_worker, role_retrieval_worker, role_maintenance,
    role_admin, role_health_reader, role_batch_issuer;
CREATE UNIQUE INDEX memory_version_anchors_erased_derivation_idx
    ON private.memory_version_anchors (tenant_id, erased_derivation_identity)
    WHERE erased_derivation_identity IS NOT NULL;

ALTER TABLE private.memory_records
    DROP CONSTRAINT memory_records_superseded_by_fkey,
    ADD CONSTRAINT memory_records_superseded_by_fkey
      FOREIGN KEY (tenant_id, superseded_by)
      REFERENCES private.memory_version_anchors (tenant_id, memory_id);
ALTER TABLE private.memory_version_anchors ADD CONSTRAINT memory_version_anchor_live_memory_fkey
    FOREIGN KEY (tenant_id, live_memory_id) REFERENCES private.memory_records (tenant_id, memory_id)
    ON DELETE CASCADE DEFERRABLE INITIALLY DEFERRED;

CREATE FUNCTION private.sync_memory_version_anchor() RETURNS trigger
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog AS $$
DECLARE
    v_erased boolean;
    v_scope text;
    v_tenant uuid;
BEGIN
    v_scope := current_setting('humaux.tenant_id', true);
    v_tenant := NULLIF(v_scope, '')::uuid;
    IF NEW.tenant_id IS DISTINCT FROM v_tenant THEN
        IF current_setting('role', true) IS DISTINCT FROM 'none' OR NOT EXISTS (
            SELECT 1 FROM pg_roles WHERE rolname = session_user AND rolsuper
        ) THEN
            RAISE EXCEPTION 'invalid memory version scope' USING ERRCODE = '42501';
        END IF;
        v_tenant := NEW.tenant_id;
        PERFORM set_config('humaux.tenant_id', v_tenant::text, true);
    END IF;
    IF TG_OP = 'UPDATE' AND NEW.superseded_by IS NOT DISTINCT FROM OLD.superseded_by THEN
        PERFORM set_config('humaux.tenant_id', COALESCE(v_scope, ''), true);
        RETURN NEW;
    END IF;
    IF TG_OP = 'INSERT' THEN
        INSERT INTO private.memory_version_anchors (tenant_id, memory_id)
        VALUES (NEW.tenant_id, NEW.memory_id)
        ON CONFLICT (tenant_id, memory_id) DO NOTHING;
        SELECT erased_derivation_identity IS NOT NULL INTO v_erased
          FROM private.memory_version_anchors
         WHERE tenant_id = NEW.tenant_id AND memory_id = NEW.memory_id
         FOR SHARE;
        IF v_erased THEN
            RAISE EXCEPTION 'erased memory identity' USING ERRCODE = '23514';
        END IF;
    END IF;
    IF NEW.superseded_by IS NOT NULL THEN
        -- ADR-0092 D-A: 0321 takes FOR UPDATE on this same successor row.
        PERFORM 1 FROM private.memory_records
         WHERE tenant_id = v_tenant AND memory_id = NEW.superseded_by AND status <> 'revoked'
         FOR KEY SHARE;
        IF NOT FOUND THEN
            RAISE EXCEPTION 'ineligible successor identity' USING ERRCODE = '23503';
        END IF;
        SELECT erased_derivation_identity IS NOT NULL INTO v_erased
          FROM private.memory_version_anchors
         WHERE tenant_id = NEW.tenant_id AND memory_id = NEW.superseded_by
         FOR SHARE;
        IF v_erased THEN
            RAISE EXCEPTION 'erased successor identity' USING ERRCODE = '23503';
        END IF;
    END IF;
    PERFORM set_config('humaux.tenant_id', COALESCE(v_scope, ''), true);
    RETURN NEW;
END;
$$;
ALTER FUNCTION private.sync_memory_version_anchor() OWNER TO role_migration_owner;
REVOKE ALL ON FUNCTION private.sync_memory_version_anchor() FROM PUBLIC;
CREATE TRIGGER memory_version_anchor_insert
    BEFORE INSERT ON private.memory_records
    FOR EACH ROW EXECUTE FUNCTION private.sync_memory_version_anchor();
CREATE TRIGGER memory_version_anchor_successor
    BEFORE UPDATE OF superseded_by ON private.memory_records
    FOR EACH ROW EXECUTE FUNCTION private.sync_memory_version_anchor();

CREATE FUNCTION private.distill_output_identity(
    p_tenant uuid, p_source uuid, p_type text, p_content jsonb
) RETURNS bytea
LANGUAGE sql IMMUTABLE STRICT SET search_path = pg_catalog AS $$
    SELECT sha256(convert_to(
        jsonb_build_array('humaux.distill-output.v1', p_tenant, p_source, p_type, p_content)::text,
        'UTF8'
    ))
$$;
ALTER FUNCTION private.distill_output_identity(uuid, uuid, text, jsonb) OWNER TO role_migration_owner;
REVOKE ALL ON FUNCTION private.distill_output_identity(uuid, uuid, text, jsonb) FROM PUBLIC;

CREATE FUNCTION private.distill_output_live(
    p_tenant uuid, p_source uuid, p_type text, p_content jsonb
) RETURNS boolean
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog AS $$
DECLARE
    v_identity bytea;
BEGIN
    IF p_tenant IS NULL OR p_tenant IS DISTINCT FROM
        NULLIF(current_setting('humaux.tenant_id', true), '')::uuid THEN
        RAISE EXCEPTION 'invalid distill output scope' USING ERRCODE = '42501';
    END IF;
    PERFORM pg_advisory_xact_lock(hashtextextended(
        'humaux.distill-output.v1:' || p_tenant::text || ':' || p_source::text, 0
    ));
    v_identity := private.distill_output_identity(p_tenant, p_source, p_type, p_content);
    RETURN NOT EXISTS (
        SELECT 1 FROM private.memory_version_anchors
         WHERE tenant_id = p_tenant AND erased_derivation_identity = v_identity
    ) AND NOT EXISTS (
        SELECT 1 FROM private.memory_records m
        JOIN private.memory_version_anchors a USING (tenant_id, memory_id)
        JOIN private.memory_evidence me ON me.memory_id = m.memory_id AND me.role = 'PRIMARY'
        WHERE m.tenant_id = p_tenant AND me.evidence_id = p_source AND m.status = 'revoked'
          AND a.live_derivation_identity = v_identity
          AND EXISTS (
              SELECT 1 FROM control.deletion_requests r
               WHERE r.tenant_id = p_tenant AND r.scope_kind = 'MEMORY'
                 AND r.scope_id = m.memory_id AND r.logical_deleted_at IS NOT NULL
                 AND r.confirm_token_id IS NOT NULL AND r.completed_at IS NULL
          )
    );
END;
$$;
ALTER FUNCTION private.distill_output_live(uuid, uuid, text, jsonb) OWNER TO role_migration_owner;
REVOKE ALL ON FUNCTION private.distill_output_live(uuid, uuid, text, jsonb) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION private.distill_output_live(uuid, uuid, text, jsonb) TO role_private_worker;

-- ADR-0092 D-A / G59-4b: qualify already-confirmed legacy lineages before erasing their payload.
CREATE OR REPLACE FUNCTION control.purge_deletion_request(p_request_id uuid) RETURNS text
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog
AS $$
DECLARE
    v_tenant uuid := NULLIF(pg_catalog.current_setting('humaux.tenant_id', true), '')::uuid;
    v_memory uuid;
    v_scope text;
    v_confirmed timestamptz;
    v_manifest bytea;
    v_requester uuid;
    v_token uuid;
    v_workspace uuid;
    v_step text;
    v_prior_anchor_marker text;
    v_removed boolean;
    v_target private.memory_records%ROWTYPE;
    v_tombstone ops.memory_lifecycle_events%ROWTYPE;
    v_previous ops.memory_lifecycle_events%ROWTYPE;
    v_requires_gap boolean;
    v_requires_identity boolean;
    v_confirmed_edgeless boolean;
    v_source uuid;
    v_identity bytea;
    v_user_context text;
    v_sources_proved boolean;
BEGIN
    SELECT r.scope_id, r.scope_kind, r.logical_deleted_at, r.manifest_hash, r.requested_by, r.confirm_token_id
      INTO v_memory, v_scope, v_confirmed, v_manifest, v_requester, v_token
      FROM control.deletion_requests r
     WHERE r.tenant_id = v_tenant
       AND r.deletion_request_id = p_request_id
       AND r.logical_deleted_at IS NOT NULL
       AND r.confirm_token_id IS NOT NULL
       AND r.completed_at IS NULL
       FOR UPDATE;
    IF NOT FOUND THEN
        RETURN 'REQUEST_NOT_ELIGIBLE';
    END IF;
    IF v_scope <> 'MEMORY' THEN
        RETURN 'SCOPE_HELD';
    END IF;
    IF NOT EXISTS (
        SELECT 1 FROM control.deletion_targets t
         WHERE t.tenant_id = v_tenant AND t.request_id = p_request_id
           AND t.kind = 'MEMORY' AND t.id = v_memory
    ) OR EXISTS (
        SELECT 1 FROM control.deletion_targets t
         WHERE t.tenant_id = v_tenant AND t.request_id = p_request_id
           AND (t.kind, t.id) <> ('MEMORY', v_memory)
    ) THEN
        RETURN 'TARGET_NOT_ELIGIBLE';
    END IF;
    IF NOT EXISTS (
        SELECT 1 FROM control.erasure_ledger l
         WHERE l.request_id = p_request_id AND l.scope_kind = v_scope
           AND l.confirmed_at = v_confirmed
           AND l.target_sha256 = ARRAY[pg_catalog.encode(pg_catalog.sha256(pg_catalog.uuid_send(v_memory)), 'hex')]
    ) THEN
        RETURN 'JOURNAL_RECEIPT_REQUIRED';
    END IF;

    SELECT s.outcome INTO v_step
      FROM ops.deletion_plan_steps s
     WHERE s.tenant_id = v_tenant AND s.deletion_request_id = p_request_id AND s.step = 'AUTHORITY_ROWS';
    IF FOUND THEN
        IF v_step = 'DONE' AND NOT EXISTS (
            SELECT 1 FROM private.memory_records m
             WHERE m.tenant_id = v_tenant AND m.memory_id = v_memory
        ) THEN
            RETURN 'PG_ALREADY_PURGED';
        END IF;
        RETURN 'PURGE_STEP_CONFLICT';
    END IF;

    SELECT * INTO v_target FROM private.memory_records
     WHERE tenant_id = v_tenant AND memory_id = v_memory AND status = 'revoked' FOR NO KEY UPDATE;
    IF NOT FOUND THEN
        RETURN 'TARGET_NOT_ELIGIBLE';
    END IF;
    SELECT me.evidence_id INTO v_source FROM private.memory_evidence me
     WHERE me.memory_id = v_memory AND me.role = 'PRIMARY'
       AND 1 = (SELECT count(*) FROM private.memory_evidence WHERE memory_id = v_memory);
    IF v_source IS NOT NULL THEN
        PERFORM pg_advisory_xact_lock(hashtextextended(
            'humaux.distill-output.v1:' || v_tenant::text || ':' || v_source::text, 0
        ));
    END IF;
    PERFORM 1 FROM private.memory_records
     WHERE tenant_id = v_tenant AND memory_id = v_memory FOR UPDATE;
    IF EXISTS (
        SELECT 1 FROM projection.private_memory_points WHERE tenant_id = v_tenant AND memory_id = v_memory
    ) OR EXISTS (
        SELECT 1 FROM projection.memory_vectors WHERE tenant_id = v_tenant AND memory_id = v_memory
    ) THEN
        RETURN 'PROJECTION_HOLD';
    END IF;
    SELECT live_derivation_identity INTO v_identity FROM private.memory_version_anchors
     WHERE tenant_id = v_tenant AND memory_id = v_memory FOR UPDATE;
    IF NOT FOUND THEN
        RETURN 'VERSION_HISTORY_HOLD';
    END IF;
    SELECT * INTO v_tombstone FROM ops.memory_lifecycle_events
     WHERE tenant_id = v_tenant AND memory_id = v_memory AND target_kind = 'MEMORY'
       AND event_id = v_target.lifecycle_head_event_id AND op = 'TOMBSTONE'
       AND reason_code = 'USER_DELETE' AND idempotency_key IN (
           p_request_id::text || ':' || v_memory::text,
           p_request_id::text || ':edgeless:' || v_memory::text
       )
       AND request_fingerprint = encode(sha256(
           convert_to('humaux.deletion.confirm.v1' || chr(10) || v_scope, 'UTF8')
           || decode('00', 'hex') || v_manifest
       ), 'hex');
    SELECT * INTO v_previous FROM ops.memory_lifecycle_events
     WHERE tenant_id = v_tenant AND memory_id = v_memory AND target_kind = 'MEMORY'
       AND event_seq < v_tombstone.event_seq
     ORDER BY event_seq DESC LIMIT 1;
    v_requires_gap := COALESCE(v_previous.op = 'SUPERSEDE', false) OR EXISTS (
        SELECT 1 FROM private.memory_records
         WHERE tenant_id = v_tenant AND superseded_by = v_memory
    );
    v_confirmed_edgeless := v_tombstone.idempotency_key IS NOT DISTINCT FROM
        (p_request_id::text || ':edgeless:' || v_memory::text);
    IF NOT v_requires_gap AND NOT v_confirmed_edgeless THEN
        RETURN 'VERSION_HISTORY_HOLD';
    END IF;

    IF v_requires_gap THEN
        IF v_previous.op IS DISTINCT FROM 'SUPERSEDE'
           OR v_previous.reason_code IS DISTINCT FROM 'EXPLICIT_SUPERSEDE'
           OR EXISTS (
               SELECT 1 FROM private.memory_records m
               LEFT JOIN ops.memory_lifecycle_events e
                 ON e.tenant_id = m.tenant_id AND e.memory_id = m.memory_id
                AND e.event_id = m.lifecycle_head_event_id AND e.target_kind = 'MEMORY'
                AND e.op = 'SUPERSEDE' AND e.replacement_memory_id = v_memory
                AND e.event_seq < v_tombstone.event_seq
               WHERE m.tenant_id = v_tenant AND m.superseded_by = v_memory AND e.event_id IS NULL
           ) THEN
            RETURN 'VERSION_HISTORY_HOLD';
        END IF;
    END IF;

    -- ADR-0092 D-A / ADR-0124 D-B: only SOURCE_REPORTED proves a non-derived producer.
    v_requires_identity := v_requires_gap OR v_identity IS NOT NULL
                           OR v_target.epistemic_status <> 'SOURCE_REPORTED';
    IF v_requires_identity THEN
        IF v_identity IS NULL OR v_source IS NULL OR
           v_identity IS DISTINCT FROM private.distill_output_identity(
               v_tenant, v_source, v_target.memory_type, v_target.content
           ) THEN
            RETURN 'DERIVATION_IDENTITY_HOLD';
        END IF;
        IF EXISTS (
            SELECT 1 FROM private.memory_records m
            JOIN private.memory_evidence me ON me.memory_id = m.memory_id AND me.role = 'PRIMARY'
            WHERE m.tenant_id = v_tenant AND m.memory_id <> v_memory AND me.evidence_id = v_source
              AND m.memory_type = v_target.memory_type AND m.content = v_target.content
        ) THEN
            RETURN 'DERIVATION_IDENTITY_HOLD';
        END IF;
    END IF;

    IF v_requires_gap THEN
        SELECT workspace_id INTO v_workspace FROM control.confirm_tokens
         WHERE tenant_id = v_tenant AND confirm_token_id = v_token AND user_id = v_requester
           AND target_id = p_request_id AND operation = 'memory.forget' AND consumed_at IS NOT NULL;
        IF v_workspace IS NULL THEN
            RETURN 'VERSION_HISTORY_HOLD';
        END IF;
        v_user_context := current_setting('humaux.user_id', true);
        PERFORM set_config('humaux.user_id', v_requester::text, true);
        SELECT EXISTS (
            SELECT 1 FROM private.evidence_objects
             WHERE tenant_id = v_tenant AND evidence_id = v_source
               AND (visibility_class <> 'WORKSPACE_SHARED' OR visibility_workspace_id = v_workspace)
        ) AND EXISTS (
            SELECT 1 FROM private.memory_records c
            JOIN private.memory_evidence me ON me.memory_id = c.memory_id AND me.role = 'PRIMARY'
            JOIN private.evidence_objects eo ON eo.tenant_id = v_tenant AND eo.evidence_id = me.evidence_id
            WHERE c.tenant_id = v_tenant AND c.memory_id = v_previous.replacement_memory_id
              AND c.status = 'active' AND eo.origin_class = 'DirectUserInput'
              AND eo.evidence_id <> v_source
              AND eo.payload_sha256 <> (
                  SELECT payload_sha256 FROM private.evidence_objects
                   WHERE tenant_id = v_tenant AND evidence_id = v_source
              )
              AND (eo.visibility_class <> 'WORKSPACE_SHARED' OR eo.visibility_workspace_id = v_workspace)
              AND 1 = (SELECT count(*) FROM private.memory_evidence WHERE memory_id = c.memory_id)
              AND NOT EXISTS (
                  SELECT 1 FROM private.evidence_edges ee WHERE ee.child_evidence_id = eo.evidence_id
              )
        ) INTO v_sources_proved;
        PERFORM set_config('humaux.user_id', COALESCE(v_user_context, ''), true);
        IF NOT v_sources_proved THEN
            RETURN 'VERSION_HISTORY_HOLD';
        END IF;
    END IF;

    BEGIN
        v_prior_anchor_marker := pg_catalog.current_setting('humaux.preserve_note_anchors', true);
        SET LOCAL humaux.preserve_note_anchors = 'on';
        IF v_requires_identity THEN
            UPDATE private.memory_version_anchors
               SET original_successor_id = CASE WHEN v_requires_gap THEN v_previous.replacement_memory_id END,
                   erased_derivation_identity = v_identity, live_derivation_identity = NULL
             WHERE tenant_id = v_tenant AND memory_id = v_memory;
        END IF;
        DELETE FROM private.memory_records m
         WHERE m.tenant_id = v_tenant AND m.memory_id = v_memory AND m.status = 'revoked';
        v_removed := FOUND;
        PERFORM pg_catalog.set_config('humaux.preserve_note_anchors', COALESCE(v_prior_anchor_marker, ''), true);
        IF NOT v_removed THEN
            RETURN 'TARGET_NOT_ELIGIBLE';
        END IF;
        IF v_requires_identity THEN
            IF ops.append_memory_lifecycle(
                v_tenant, 'MEMORY', v_memory, 'ERASE', 'PRIVACY_ERASE',
                v_tombstone.actor_principal_id, NULL, NULL, NULL, NULL,
                p_request_id::text || CASE WHEN v_requires_gap THEN ':version-gap' ELSE ':derivation' END,
                v_tombstone.request_fingerprint, NULL, NULL
            ) IS NULL THEN
                RAISE EXCEPTION 'PURGE_STEP_CONFLICT' USING ERRCODE = '40001';
            END IF;
        END IF;
        IF NOT ops.record_deletion_plan_step(p_request_id, v_tenant, 'AUTHORITY_ROWS', 2::smallint, 'DONE', NULL) THEN
            RAISE EXCEPTION 'PURGE_STEP_CONFLICT' USING ERRCODE = '40001';
        END IF;
    EXCEPTION WHEN foreign_key_violation THEN
        RETURN 'RETAINED_REFERENCE';
    END;
    RETURN 'PG_PURGED';
END;
$$;

-- ADR-0092 D-A: attest the no-edge check for newly accepted MEMORY requests.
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
