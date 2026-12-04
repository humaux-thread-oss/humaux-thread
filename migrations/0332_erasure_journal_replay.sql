-- ADR-0121 D-E: restore control plane stages independent checkpoints outside the candidate.
CREATE TABLE control.erasure_replay_checkpoint (
    singleton boolean PRIMARY KEY CHECK (singleton),
    backup_generation uuid NOT NULL,
    cutover_generation uuid NOT NULL,
    backup_record_no bigint NOT NULL CHECK (backup_record_no >= 0),
    backup_sha256 bytea NOT NULL CHECK (octet_length(backup_sha256) = 32),
    cutover_record_no bigint NOT NULL CHECK (cutover_record_no >= backup_record_no),
    cutover_sha256 bytea NOT NULL CHECK (octet_length(cutover_sha256) = 32),
    confirmations uuid[] NOT NULL,
    active_targets jsonb,
    verified_targets jsonb NOT NULL DEFAULT '[]'::jsonb
);
ALTER TABLE control.erasure_replay_checkpoint OWNER TO role_migration_owner;
ALTER TABLE control.erasure_replay_checkpoint ENABLE ROW LEVEL SECURITY;
ALTER TABLE control.erasure_replay_checkpoint FORCE ROW LEVEL SECURITY;
CREATE POLICY erasure_replay_checkpoint_owner ON control.erasure_replay_checkpoint
    TO role_migration_owner USING (true) WITH CHECK (true);
REVOKE ALL ON TABLE control.erasure_replay_checkpoint
    FROM PUBLIC, role_gateway, role_maintenance, role_private_worker, role_consolidation_worker,
         role_public_worker, role_retrieval_worker, role_batch_issuer, role_admin, role_health_reader;

CREATE FUNCTION private.erasure_replay_scratch() RETURNS boolean
LANGUAGE sql STABLE SECURITY INVOKER SET search_path = pg_catalog
AS $$
    SELECT current_database() = 'humaux_thread_ci_candidate'
       AND current_setting('listen_addresses') = '' AND inet_server_addr() IS NULL
       AND EXISTS (SELECT FROM pg_database d WHERE d.datname = current_database()
                   AND shobj_description(d.oid, 'pg_database') = 'humaux-dr-01b-scratch')
$$;
ALTER FUNCTION private.erasure_replay_scratch() OWNER TO role_migration_owner;
REVOKE ALL ON FUNCTION private.erasure_replay_scratch() FROM PUBLIC;

CREATE FUNCTION private.clear_memory_erasure_payload(p_tenant uuid, p_memory uuid, p_identity bytea, p_successor uuid)
RETURNS boolean LANGUAGE plpgsql SECURITY INVOKER SET search_path = pg_catalog
SET humaux.preserve_note_anchors = 'on'
AS $$
BEGIN
    IF p_identity IS NOT NULL THEN
        UPDATE private.memory_version_anchors
           SET original_successor_id = p_successor, erased_derivation_identity = p_identity,
               live_derivation_identity = NULL
         WHERE tenant_id = p_tenant AND memory_id = p_memory;
        IF NOT FOUND THEN
            RETURN false;
        END IF;
    END IF;
    DELETE FROM private.memory_records
     WHERE tenant_id = p_tenant AND memory_id = p_memory AND status = 'revoked';
    RETURN FOUND;
END;
$$;
ALTER FUNCTION private.clear_memory_erasure_payload(uuid, uuid, bytea, uuid) OWNER TO role_migration_owner;
REVOKE ALL ON FUNCTION private.clear_memory_erasure_payload(uuid, uuid, bytea, uuid) FROM PUBLIC;

CREATE FUNCTION private.clear_evidence_erasure_payload(v_tenant uuid, v_roots uuid[])
RETURNS void LANGUAGE plpgsql SECURITY INVOKER SET search_path = pg_catalog
AS $$
BEGIN
    DELETE FROM private.artifact_parts WHERE tenant_id = v_tenant AND artifact_id = ANY(v_roots);
    DELETE FROM private.artifacts WHERE artifact_id = ANY(v_roots);
    DELETE FROM private.events WHERE event_id = ANY(v_roots);
    DELETE FROM private.evidence_sources WHERE tenant_id = v_tenant AND evidence_id = ANY(v_roots);
    DELETE FROM private.evidence_task_runs WHERE tenant_id = v_tenant AND evidence_id = ANY(v_roots);
    DELETE FROM private.evidence_subjects WHERE tenant_id = v_tenant AND evidence_id = ANY(v_roots);
    DELETE FROM private.evidence_affects WHERE tenant_id = v_tenant AND evidence_id = ANY(v_roots);
    DELETE FROM private.evidence_projects WHERE tenant_id = v_tenant AND evidence_id = ANY(v_roots);
    DELETE FROM private.observations WHERE tenant_id = v_tenant AND evidence_id = ANY(v_roots);
    DELETE FROM private.processing_runs WHERE tenant_id = v_tenant AND evidence_id = ANY(v_roots);
    DELETE FROM private.distill_candidates WHERE tenant_id = v_tenant AND source_evidence_id = ANY(v_roots);
    DELETE FROM private.evidence_edges WHERE child_evidence_id = ANY(v_roots);

    UPDATE private.evidence_objects
       SET evidence_kind = NULL, payload_sha256 = NULL, data_class = NULL, origin_class = NULL,
           origin_principal_id = NULL, origin_connector_id = NULL, visibility_class = NULL,
           visibility_user_id = NULL, visibility_workspace_id = NULL, reasoning_domain_id = NULL
     WHERE tenant_id = v_tenant AND evidence_id = ANY(v_roots);
END;
$$;
ALTER FUNCTION private.clear_evidence_erasure_payload(uuid, uuid[]) OWNER TO role_migration_owner;
REVOKE ALL ON FUNCTION private.clear_evidence_erasure_payload(uuid, uuid[]) FROM PUBLIC;

CREATE OR REPLACE FUNCTION private.evidence_purge_root(p_evidence uuid) RETURNS boolean
LANGUAGE sql STABLE SECURITY INVOKER SET search_path = pg_catalog
AS $$
    SELECT current_user = 'role_migration_owner' AND (EXISTS (
        SELECT 1 FROM control.deletion_targets t
        JOIN control.deletion_requests r
          ON (r.tenant_id, r.deletion_request_id) = (t.tenant_id, t.request_id)
        WHERE t.tenant_id = NULLIF(current_setting('humaux.tenant_id', true), '')::uuid
          AND t.request_id = NULLIF(current_setting('humaux.evidence_purge_request', true), '')::uuid
          AND t.kind = 'EVIDENCE' AND t.id = p_evidence
          AND r.scope_kind = 'EVIDENCE_CLOSURE' AND r.confirm_token_id IS NOT NULL
          AND r.logical_deleted_at IS NOT NULL AND r.completed_at IS NULL
    ) OR (private.erasure_replay_scratch() AND EXISTS (
        SELECT FROM control.erasure_replay_checkpoint c
         CROSS JOIN LATERAL jsonb_array_elements(c.active_targets) AS target
         WHERE c.singleton AND target->>'kind' = 'EVIDENCE'
           AND target->>'sha256' = private.erasure_journal_v2_target_hash('EVIDENCE', p_evidence)
    )));
$$;

CREATE OR REPLACE FUNCTION private.purge_evidence_closure(p_request uuid) RETURNS text
LANGUAGE plpgsql SECURITY INVOKER SET search_path = pg_catalog
SET humaux.evidence_purge_request = ''
SET humaux.user_id = ''
SET humaux.preserve_note_anchors = ''
SET humaux.fingerprint_retirement_event = ''
SET humaux.fingerprint_retirement_reservation = ''
AS $$
DECLARE
    v_tenant uuid := NULLIF(current_setting('humaux.tenant_id', true), '')::uuid;
    v_request control.deletion_requests%ROWTYPE;
    v_roots uuid[];
    v_manifest bytea;
    v_targets text[];
    v_step text;
    v_payload_cleared boolean;
    v_fingerprint_pending boolean;
    v_target private.memory_records%ROWTYPE;
    v_source uuid;
    v_identity bytea;
    v_tombstone ops.memory_lifecycle_events%ROWTYPE;
    v_intent text;
    v_receipt control.operation_receipts%ROWTYPE;
    v_retirement_event uuid;
    v_erased_count bigint := 0;
BEGIN
    SELECT array_agg(id ORDER BY id) FILTER (WHERE kind = 'EVIDENCE'),
           sha256(convert_to('humaux.deletion.manifest.v1' || chr(10), 'UTF8')
                || string_agg(convert_to(kind, 'UTF8') || decode('00','hex') || uuid_send(id),
                              ''::bytea ORDER BY kind COLLATE "C", id)),
           array_agg(DISTINCT encode(sha256(uuid_send(id)), 'hex') ORDER BY encode(sha256(uuid_send(id)), 'hex'))
      INTO v_roots, v_manifest, v_targets
      FROM control.deletion_targets
     WHERE tenant_id = v_tenant AND request_id = p_request;
    IF current_user <> 'role_migration_owner' OR v_roots IS NULL THEN
        RETURN 'REQUEST_NOT_ELIGIBLE';
    END IF;

    PERFORM set_config('humaux.evidence_purge_request', p_request::text, true);
    PERFORM 1 FROM private.evidence_objects
     WHERE tenant_id = v_tenant AND evidence_id = ANY(v_roots)
     ORDER BY evidence_id FOR NO KEY UPDATE;
    SELECT * INTO v_request FROM control.deletion_requests
     WHERE tenant_id = v_tenant AND deletion_request_id = p_request AND scope_kind = 'EVIDENCE_CLOSURE'
       AND logical_deleted_at IS NOT NULL AND confirm_token_id IS NOT NULL AND completed_at IS NULL
     FOR UPDATE;
    IF NOT FOUND OR v_request.manifest_hash IS DISTINCT FROM v_manifest
       OR v_request.scope_id IS DISTINCT FROM v_roots[1] THEN
        RETURN 'REQUEST_NOT_ELIGIBLE';
    END IF;
    IF NOT EXISTS (
        SELECT FROM control.erasure_ledger l WHERE l.request_id = p_request
           AND l.scope_kind = v_request.scope_kind AND l.confirmed_at = v_request.logical_deleted_at
           AND l.target_sha256 = v_targets
    ) THEN
        RETURN 'JOURNAL_RECEIPT_REQUIRED';
    END IF;

    SELECT outcome INTO v_step FROM ops.deletion_plan_steps
     WHERE tenant_id = v_tenant AND deletion_request_id = p_request AND step = 'AUTHORITY_ROWS';
    IF FOUND THEN
        IF v_step = 'DONE' AND EXISTS (
            SELECT FROM private.evidence_closure_pg_census(v_tenant, p_request, v_roots)
             WHERE payload_cleared
        ) THEN
            IF NOT private.evidence_closure_fingerprint_pending(v_tenant, v_roots) AND EXISTS (
                SELECT FROM control.operation_receipts r
                JOIN control.audit_events a
                  ON (a.tenant_id,a.audit_event_id) = (r.tenant_id,r.fingerprint_retired_by)
                WHERE r.tenant_id = v_tenant AND a.request_id = p_request::text
                  AND a.action = 'REQUEST_FINGERPRINT_RETIRED' AND a.result = 'OK'
            ) THEN
                UPDATE ops.deletion_plan_steps SET detail = NULL
                 WHERE tenant_id = v_tenant AND deletion_request_id = p_request
                   AND step = 'AUTHORITY_ROWS' AND detail = 'REQUEST_FINGERPRINT_PENDING';
            END IF;
            RETURN 'PG_ALREADY_PURGED';
        END IF;
        RETURN 'PG_HOLD';
    END IF;
    IF EXISTS (
        SELECT FROM control.deletion_targets t
          LEFT JOIN private.evidence_objects e
            ON (e.tenant_id, e.evidence_id) = (t.tenant_id, t.id)
         WHERE t.tenant_id = v_tenant AND t.request_id = p_request AND t.kind = 'EVIDENCE'
           AND (e.payload_sha256 IS NULL OR e.visibility_class IS DISTINCT FROM 'USER_PRIVATE'
                OR e.visibility_user_id IS DISTINCT FROM v_request.requested_by
                OR t.erasure_principal_id IS NULL
                OR e.origin_principal_id IS DISTINCT FROM t.erasure_principal_id)
    ) THEN
        RETURN 'PG_HOLD';
    END IF;
    IF EXISTS (SELECT FROM private.artifacts WHERE artifact_id = ANY(v_roots)) AND NOT EXISTS (
        SELECT FROM ops.deletion_plan_steps WHERE tenant_id = v_tenant AND deletion_request_id = p_request
          AND step = 'OBJECT_BYTES' AND outcome = 'DONE'
    ) THEN
        RETURN 'PG_HOLD';
    END IF;

    PERFORM set_config('humaux.user_id', v_request.requested_by::text, true);
    PERFORM set_config('humaux.preserve_note_anchors', 'on', true);
    v_intent := encode(sha256(
        convert_to('humaux.deletion.confirm.v1' || chr(10) || v_request.scope_kind, 'UTF8')
        || decode('00', 'hex') || v_manifest
    ), 'hex');
    BEGIN
        -- ADR-0092 D-C. The legacy join finds blockers; a live, exact frozen binding grants authority.
        FOR v_receipt IN
            SELECT r.* FROM control.operation_receipts r
              JOIN ops.outbox o ON (o.tenant_id,o.commit_seq) = (r.tenant_id,r.commit_seq)
             WHERE r.tenant_id = v_tenant AND o.evidence_id = ANY(v_roots) AND o.event_type = 'EVIDENCE_ACCEPTED'
             ORDER BY r.tenant_id,r.principal_id,r.scope_kind,r.scope_id,r.operation,r.idempotency_key
        LOOP
            IF NOT pg_try_advisory_xact_lock(hashtextextended(
                'operation-receipt:' || v_tenant || ':' || v_receipt.principal_id || ':'
                || v_receipt.scope_kind || ':' || v_receipt.scope_id || ':' || v_receipt.operation
                || ':' || v_receipt.idempotency_key, 0
            )) OR NOT pg_try_advisory_xact_lock(hashtextextended(
                'quota-request:' || v_tenant || ':' || v_receipt.request_id, 0
            )) THEN
                RAISE SQLSTATE 'P0325';
            END IF;

            IF NOT EXISTS (
                SELECT FROM control.operation_receipts r
                JOIN control.usage_reservations u
                  ON (u.tenant_id,u.request_id,u.reservation_id,u.principal_id,u.operation)
                   = (r.tenant_id,r.request_id,r.reservation_id,r.principal_id,r.operation)
                JOIN control.deletion_targets t
                  ON t.tenant_id = r.tenant_id AND t.request_id = p_request AND t.kind = 'EVIDENCE'
                 AND t.id = r.evidence_id AND t.erasure_principal_id = r.principal_id
                JOIN private.evidence_objects e ON (e.tenant_id,e.evidence_id) = (t.tenant_id,t.id)
                JOIN ops.outbox o ON (o.tenant_id,o.commit_seq,o.evidence_id) = (r.tenant_id,r.commit_seq,t.id)
                JOIN projection.stream_log s ON (s.tenant_id,s.commit_seq) = (r.tenant_id,r.commit_seq)
                WHERE r.tenant_id = v_tenant AND r.reservation_id = v_receipt.reservation_id
                  AND r.status = 'COMMITTED' AND u.status = 'CONSUMED'
                  AND u.request_fingerprint = r.request_fingerprint AND u.units = 1
                  AND r.user_id = v_request.requested_by AND e.origin_class = 'AuthenticatedAgent'
                  AND e.origin_principal_id = t.erasure_principal_id
                  AND e.visibility_class = 'USER_PRIVATE' AND e.visibility_user_id = r.user_id
                  AND o.event_type = 'EVIDENCE_ACCEPTED'
                  AND (s.scope_kind,s.scope_id,s.domain,s.projection_kind,s.projection_version,s.stream_seq)
                    = (r.scope_kind,r.scope_id,r.domain,r.projection_kind,r.projection_version,r.stream_seq)
                  AND NOT EXISTS (
                      SELECT FROM control.operation_receipts other
                       WHERE other.tenant_id = r.tenant_id AND other.reservation_id <> r.reservation_id
                         AND (other.evidence_id = t.id OR other.commit_seq = r.commit_seq)
                  )
            ) THEN
                RAISE SQLSTATE 'P0325';
            END IF;

            IF v_retirement_event IS NULL THEN
                INSERT INTO control.audit_events (tenant_id, actor_type, action, resource_type, result, request_id)
                VALUES (v_tenant, 'system', 'REQUEST_FINGERPRINT_RETIRED', 'deletion_request', 'OK', p_request::text)
                RETURNING audit_event_id INTO v_retirement_event;
            END IF;
            PERFORM set_config('humaux.fingerprint_retirement_event', v_retirement_event::text, true);
            PERFORM set_config('humaux.fingerprint_retirement_reservation', v_receipt.reservation_id::text, true);
            UPDATE control.operation_receipts
               SET request_fingerprint = NULL, fingerprint_retired_by = v_retirement_event
             WHERE tenant_id = v_tenant AND reservation_id = v_receipt.reservation_id;
            IF NOT FOUND THEN
                RAISE SQLSTATE 'P0325';
            END IF;
            UPDATE control.usage_reservations
               SET request_fingerprint = NULL, fingerprint_retired_by = v_retirement_event
             WHERE tenant_id = v_tenant AND reservation_id = v_receipt.reservation_id;
            IF NOT FOUND THEN
                RAISE SQLSTATE 'P0325';
            END IF;
            PERFORM set_config('humaux.fingerprint_retirement_event', '', true);
            PERFORM set_config('humaux.fingerprint_retirement_reservation', '', true);
        END LOOP;

        FOR v_target IN
            SELECT m.* FROM control.deletion_targets t
              JOIN private.memory_records m ON (m.tenant_id, m.memory_id) = (t.tenant_id, t.id)
             WHERE t.tenant_id = v_tenant AND t.request_id = p_request AND t.kind = 'MEMORY'
             ORDER BY m.memory_id FOR UPDATE OF m
        LOOP
            SELECT * INTO v_tombstone FROM ops.memory_lifecycle_events
             WHERE tenant_id = v_tenant AND target_kind = 'MEMORY' AND memory_id = v_target.memory_id
               AND event_id = v_target.lifecycle_head_event_id AND op = 'TOMBSTONE' AND reason_code = 'USER_DELETE'
               AND idempotency_key = p_request::text || ':' || v_target.memory_id::text
               AND request_fingerprint = v_intent;
            IF NOT FOUND OR v_target.status <> 'revoked' OR v_target.superseded_by IS NOT NULL THEN
                RAISE SQLSTATE 'P0325';
            END IF;
            SELECT evidence_id INTO v_source FROM private.memory_evidence
             WHERE memory_id = v_target.memory_id AND role = 'PRIMARY'
               AND 1 = (SELECT count(*) FROM private.memory_evidence WHERE memory_id = v_target.memory_id);
            SELECT live_derivation_identity INTO v_identity FROM private.memory_version_anchors
             WHERE tenant_id = v_tenant AND memory_id = v_target.memory_id FOR UPDATE;
            IF v_identity IS NULL OR v_source IS NULL OR NOT (v_source = ANY(v_roots))
               OR v_identity <> private.distill_output_identity(
                   v_tenant, v_source, v_target.memory_type, v_target.content
               ) OR EXISTS (
                   SELECT FROM private.memory_records m
                     JOIN private.memory_evidence me ON me.memory_id = m.memory_id AND me.role = 'PRIMARY'
                    WHERE m.tenant_id = v_tenant AND m.memory_id <> v_target.memory_id
                      AND me.evidence_id = v_source AND m.memory_type = v_target.memory_type
                      AND m.content = v_target.content
               ) OR EXISTS (
                   SELECT FROM projection.private_memory_points
                    WHERE tenant_id = v_tenant AND memory_id = v_target.memory_id
               ) OR EXISTS (
                   SELECT FROM projection.memory_vectors
                    WHERE tenant_id = v_tenant AND memory_id = v_target.memory_id
               ) THEN
                RAISE SQLSTATE 'P0325';
            END IF;
            IF NOT private.clear_memory_erasure_payload(v_tenant, v_target.memory_id, v_identity, NULL) THEN
                RAISE SQLSTATE 'P0325';
            END IF;
            IF ops.append_memory_lifecycle(
                v_tenant, 'MEMORY', v_target.memory_id, 'ERASE', 'PRIVACY_ERASE',
                v_tombstone.actor_principal_id, NULL, NULL, NULL, NULL,
                p_request::text || ':derivation:' || v_target.memory_id::text, v_intent, NULL, NULL
            ) IS NULL THEN
                RAISE SQLSTATE 'P0325';
            END IF;
            v_erased_count := v_erased_count + 1;
        END LOOP;
        IF v_erased_count <> (SELECT count(*) FROM control.deletion_targets
                               WHERE tenant_id = v_tenant AND request_id = p_request AND kind = 'MEMORY') THEN
            RAISE SQLSTATE 'P0325';
        END IF;

        PERFORM private.clear_evidence_erasure_payload(v_tenant, v_roots);
        UPDATE control.operation_receipts SET evidence_id = NULL
         WHERE tenant_id = v_tenant AND evidence_id = ANY(v_roots);
        UPDATE control.deletion_targets SET erasure_principal_id = NULL
         WHERE tenant_id = v_tenant AND request_id = p_request AND kind = 'EVIDENCE';
        SELECT payload_cleared, request_fingerprint_pending INTO v_payload_cleared, v_fingerprint_pending
          FROM private.evidence_closure_pg_census(v_tenant, p_request, v_roots);
        IF v_payload_cleared IS DISTINCT FROM true
           OR NOT ops.record_deletion_plan_step(
               p_request, v_tenant, 'AUTHORITY_ROWS', 2::smallint, 'DONE',
               CASE WHEN v_fingerprint_pending THEN 'REQUEST_FINGERPRINT_PENDING' END
           ) THEN
            RAISE SQLSTATE 'P0325';
        END IF;
    EXCEPTION WHEN SQLSTATE 'P0325' OR foreign_key_violation OR unique_violation THEN
        RETURN 'PG_HOLD';
    END;
    RETURN 'PG_PURGED';
END;
$$;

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
    IF EXISTS (
        SELECT FROM control.deletion_requests
         WHERE tenant_id = v_tenant AND deletion_request_id = p_request_id AND scope_kind = 'EVIDENCE_CLOSURE'
    ) THEN
        RETURN private.purge_evidence_closure(p_request_id);
    END IF;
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
        IF NOT private.clear_memory_erasure_payload(
            v_tenant, v_memory, v_identity,
            CASE WHEN v_requires_gap THEN v_previous.replacement_memory_id END
        ) THEN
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

CREATE FUNCTION private.erasure_replay_candidates(p_tenant uuid, p_record control.erasure_journal_v2, p_prior jsonb)
RETURNS TABLE (kind text, id uuid)
LANGUAGE sql STABLE SECURITY INVOKER SET search_path = pg_catalog
AS $$
    SELECT c.kind, c.id
    FROM (
        SELECT 'EVIDENCE'::text AS kind, evidence_id AS id FROM private.evidence_objects
         WHERE tenant_id = p_tenant
        UNION
        SELECT 'MEMORY', memory_id FROM private.memory_records WHERE tenant_id = p_tenant
        UNION
        SELECT 'MEMORY', memory_id FROM private.memory_version_anchors WHERE tenant_id = p_tenant
        UNION
        SELECT t.kind, t.id FROM control.deletion_targets t JOIN control.deletion_requests r
          ON (r.tenant_id, r.deletion_request_id) = (t.tenant_id, t.request_id)
         WHERE t.tenant_id = p_tenant AND t.request_id = p_record.request_id
           AND r.scope_kind = p_record.scope_kind AND r.manifest_hash = p_record.manifest_sha256
           AND r.logical_deleted_at IS NOT NULL
        UNION
        SELECT c.kind, c.id FROM jsonb_to_recordset(p_prior) AS c(tenant uuid, kind text, id uuid)
         WHERE c.tenant = p_tenant
    ) c
    WHERE EXISTS (
        SELECT FROM jsonb_array_elements(p_record.typed_targets) AS t
         WHERE t->>'kind' = c.kind
           AND t->>'sha256' = private.erasure_journal_v2_target_hash(c.kind, c.id)
    )
$$;
ALTER FUNCTION private.erasure_replay_candidates(uuid, control.erasure_journal_v2, jsonb) OWNER TO role_migration_owner;
REVOKE ALL ON FUNCTION private.erasure_replay_candidates(uuid, control.erasure_journal_v2, jsonb) FROM PUBLIC;

CREATE FUNCTION private.replay_erasure_memory(p_tenant uuid, p_memory uuid, p_roots uuid[])
RETURNS void LANGUAGE plpgsql SECURITY INVOKER SET search_path = pg_catalog
AS $$
DECLARE
    v_target private.memory_records%ROWTYPE;
    v_source uuid;
    v_identity bytea;
BEGIN
    SELECT * INTO v_target FROM private.memory_records
     WHERE tenant_id = p_tenant AND memory_id = p_memory FOR UPDATE;
    IF NOT FOUND THEN
        RETURN;
    END IF;
    IF v_target.superseded_by IS NOT NULL OR v_target.status = 'superseded'
       OR EXISTS (SELECT FROM private.memory_records WHERE tenant_id = p_tenant AND superseded_by = p_memory)
       OR EXISTS (SELECT FROM projection.private_memory_points WHERE tenant_id = p_tenant AND memory_id = p_memory)
       OR EXISTS (SELECT FROM projection.memory_vectors WHERE tenant_id = p_tenant AND memory_id = p_memory) THEN
        RAISE EXCEPTION 'ERASURE_REPLAY_MEMORY_HOLD' USING ERRCODE = '55000';
    END IF;

    SELECT live_derivation_identity INTO v_identity FROM private.memory_version_anchors
     WHERE tenant_id = p_tenant AND memory_id = p_memory FOR UPDATE;
    IF NOT FOUND THEN
        RAISE EXCEPTION 'ERASURE_REPLAY_MEMORY_HOLD' USING ERRCODE = '55000';
    END IF;
    IF p_roots IS NOT NULL OR v_identity IS NOT NULL OR v_target.epistemic_status <> 'SOURCE_REPORTED' THEN
        SELECT me.evidence_id INTO v_source FROM private.memory_evidence me
         WHERE me.memory_id = p_memory AND me.role = 'PRIMARY'
           AND 1 = (SELECT count(*) FROM private.memory_evidence WHERE memory_id = p_memory);
        IF v_identity IS NULL OR v_source IS NULL OR (p_roots IS NOT NULL AND NOT (v_source = ANY(p_roots)))
           OR v_identity IS DISTINCT FROM private.distill_output_identity(
               p_tenant, v_source, v_target.memory_type, v_target.content
           ) OR EXISTS (
               SELECT FROM private.memory_records m JOIN private.memory_evidence me
                 ON me.memory_id = m.memory_id AND me.role = 'PRIMARY'
                WHERE m.tenant_id = p_tenant AND m.memory_id <> p_memory AND me.evidence_id = v_source
                  AND m.memory_type = v_target.memory_type AND m.content = v_target.content
           ) THEN
            RAISE EXCEPTION 'ERASURE_REPLAY_MEMORY_HOLD' USING ERRCODE = '55000';
        END IF;
    END IF;

    UPDATE private.memory_records SET status = 'revoked'
     WHERE tenant_id = p_tenant AND memory_id = p_memory;
    IF private.clear_memory_erasure_payload(p_tenant, p_memory, v_identity, NULL) IS DISTINCT FROM true THEN
        RAISE EXCEPTION 'ERASURE_REPLAY_MEMORY_HOLD' USING ERRCODE = '55000';
    END IF;
END;
$$;
ALTER FUNCTION private.replay_erasure_memory(uuid, uuid, uuid[]) OWNER TO role_migration_owner;
REVOKE ALL ON FUNCTION private.replay_erasure_memory(uuid, uuid, uuid[]) FROM PUBLIC;

CREATE FUNCTION control.replay_erasure_journal(p_records jsonb) RETURNS text
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog
SET humaux.tenant_id = ''
SET humaux.user_id = ''
SET humaux.evidence_purge_request = ''
AS $$
DECLARE
    v_checkpoint control.erasure_replay_checkpoint%ROWTYPE;
    v_record control.erasure_journal_v2%ROWTYPE;
    v_item jsonb;
    v_found jsonb;
    v_plan jsonb := '[]'::jsonb;
    v_tenant uuid;
    v_match uuid;
    v_roots uuid[];
    v_memory uuid;
    v_manifest bytea;
    v_count bigint;
BEGIN
    IF NOT private.erasure_replay_scratch() THEN
        RAISE EXCEPTION 'ERASURE_REPLAY_REQUIRES_SCRATCH' USING ERRCODE = '42501';
    END IF;
    IF current_setting('fsync') <> 'on' OR jsonb_typeof(p_records) IS DISTINCT FROM 'array' THEN
        RAISE EXCEPTION 'ERASURE_REPLAY_JOURNAL_UNPROVED' USING ERRCODE = '55000';
    END IF;
    IF EXISTS (SELECT FROM jsonb_array_elements(p_records) r WHERE r->>'scope_kind' = 'TENANT') THEN
        RAISE EXCEPTION 'not_applicable: control.replay_erasure_journal(TENANT)' USING ERRCODE = '55000';
    END IF;
    SELECT * INTO v_checkpoint FROM control.erasure_replay_checkpoint WHERE singleton FOR UPDATE;
    IF NOT FOUND OR v_checkpoint.active_targets IS NOT NULL OR private.verify_erasure_journal_v2(
        p_records, v_checkpoint.backup_generation, v_checkpoint.backup_record_no, v_checkpoint.backup_sha256,
        v_checkpoint.cutover_generation, v_checkpoint.cutover_record_no, v_checkpoint.cutover_sha256,
        v_checkpoint.confirmations
    ) IS DISTINCT FROM true THEN
        RAISE EXCEPTION 'ERASURE_REPLAY_JOURNAL_UNPROVED' USING ERRCODE = '55000';
    END IF;

    FOR v_tenant IN SELECT tenant_id FROM control.tenants ORDER BY tenant_id LOOP
        PERFORM set_config('humaux.tenant_id', v_tenant::text, true);
        IF EXISTS (
            SELECT FROM control.deletion_requests WHERE tenant_id = v_tenant
             AND logical_deleted_at IS NOT NULL AND scope_kind = 'TENANT'
        ) THEN
            RAISE EXCEPTION 'not_applicable: control.replay_erasure_journal(TENANT)' USING ERRCODE = '55000';
        END IF;
        IF EXISTS (
            SELECT FROM control.deletion_requests r
             WHERE r.tenant_id = v_tenant AND r.logical_deleted_at IS NOT NULL AND NOT EXISTS (
                SELECT FROM jsonb_array_elements(p_records) j
                 WHERE (j->>'record_no')::bigint <= v_checkpoint.backup_record_no
                   AND (j->>'request_id')::uuid = r.deletion_request_id AND j->>'scope_kind' = r.scope_kind
                   AND (j->>'confirmed_at_micros')::bigint = (extract(epoch FROM r.logical_deleted_at) * 1000000)::bigint
                   AND (j->>'manifest_sha256')::bytea = r.manifest_hash
             )
        ) THEN
            RAISE EXCEPTION 'ERASURE_REPLAY_SNAPSHOT_UNPROVED' USING ERRCODE = '55000';
        END IF;
    END LOOP;
    IF EXISTS (
        SELECT FROM control.erasure_ledger l WHERE NOT EXISTS (
            SELECT FROM jsonb_array_elements(p_records) j
             WHERE (j->>'record_no')::bigint <= v_checkpoint.backup_record_no
               AND (j->>'request_id')::uuid = l.request_id AND j->>'scope_kind' = l.scope_kind
               AND (j->>'confirmed_at_micros')::bigint = (extract(epoch FROM l.confirmed_at) * 1000000)::bigint
        )
    ) THEN
        RAISE EXCEPTION 'ERASURE_REPLAY_SNAPSHOT_UNPROVED' USING ERRCODE = '55000';
    END IF;

    FOR v_item IN SELECT value FROM jsonb_array_elements(p_records) LOOP
        v_record := jsonb_populate_record(NULL::control.erasure_journal_v2, v_item);
        UPDATE control.erasure_replay_checkpoint SET active_targets = v_record.typed_targets WHERE singleton;
        v_match := NULL;
        FOR v_tenant IN SELECT tenant_id FROM control.tenants ORDER BY tenant_id LOOP
            PERFORM set_config('humaux.tenant_id', v_tenant::text, true);
            SELECT count(*), sha256(convert_to('humaux.deletion.manifest.v1' || chr(10), 'UTF8')
                       || string_agg(convert_to(kind, 'UTF8') || decode('00', 'hex') || uuid_send(id),
                           ''::bytea ORDER BY kind COLLATE "C", id)),
                   jsonb_agg(jsonb_build_object('tenant', v_tenant, 'kind', kind, 'id', id) ORDER BY kind, id)
              INTO v_count, v_manifest, v_found
              FROM private.erasure_replay_candidates(v_tenant, v_record, v_checkpoint.verified_targets);
            IF v_count > 0 THEN
                IF v_match IS NOT NULL OR v_count <> jsonb_array_length(v_record.typed_targets)
                   OR v_manifest IS DISTINCT FROM v_record.manifest_sha256 THEN
                    RAISE EXCEPTION 'ERASURE_REPLAY_TARGET_UNPROVED' USING ERRCODE = '55000';
                END IF;
                v_match := v_tenant;
                v_plan := v_plan || jsonb_build_array(jsonb_build_object(
                    'tenant', v_tenant, 'request', v_record.request_id, 'typed', v_record.typed_targets,
                    'targets', v_found,
                    'apply', v_record.record_no > v_checkpoint.backup_record_no OR EXISTS (
                        SELECT FROM control.deletion_requests
                         WHERE tenant_id = v_tenant AND deletion_request_id = v_record.request_id
                           AND logical_deleted_at IS NOT NULL AND completed_at IS NULL
                    )));
            END IF;
        END LOOP;
        IF v_match IS NULL THEN
            RAISE EXCEPTION 'ERASURE_REPLAY_TARGET_UNPROVED' USING ERRCODE = '55000';
        END IF;
    END LOOP;
    IF EXISTS (
        SELECT FROM control.erasure_ledger l
         WHERE l.target_sha256 IS DISTINCT FROM ARRAY(
            SELECT DISTINCT encode(sha256(uuid_send((t->>'id')::uuid)), 'hex')
              FROM jsonb_array_elements(v_plan) p CROSS JOIN LATERAL jsonb_array_elements(p->'targets') t
             WHERE (p->>'request')::uuid = l.request_id
             ORDER BY 1
         )
    ) THEN
        RAISE EXCEPTION 'ERASURE_REPLAY_SNAPSHOT_UNPROVED' USING ERRCODE = '55000';
    END IF;

    FOR v_item IN SELECT value FROM jsonb_array_elements(v_plan) WHERE value->>'apply' = 'true' LOOP
        v_tenant := (v_item->>'tenant')::uuid;
        PERFORM set_config('humaux.tenant_id', v_tenant::text, true);
        UPDATE control.erasure_replay_checkpoint SET active_targets = v_item->'typed' WHERE singleton;
        SELECT array_agg(id ORDER BY id) FILTER (WHERE kind = 'EVIDENCE') INTO v_roots
          FROM jsonb_to_recordset(v_item->'targets') AS x(kind text, id uuid);
        IF v_roots IS NOT NULL AND (
            EXISTS (SELECT FROM private.artifacts WHERE artifact_id = ANY(v_roots))
            OR EXISTS (SELECT FROM control.operation_receipts WHERE tenant_id = v_tenant AND evidence_id = ANY(v_roots))
        ) THEN
            RAISE EXCEPTION 'ERASURE_REPLAY_EXTERNAL_COPY_HOLD' USING ERRCODE = '55000';
        END IF;
        FOR v_memory IN SELECT id FROM jsonb_to_recordset(v_item->'targets') AS x(kind text, id uuid)
                         WHERE kind = 'MEMORY' ORDER BY id LOOP
            PERFORM private.replay_erasure_memory(v_tenant, v_memory, v_roots);
        END LOOP;
        IF v_roots IS NOT NULL THEN
            SELECT array_agg(evidence_id ORDER BY evidence_id) INTO v_roots FROM private.evidence_objects
             WHERE tenant_id = v_tenant AND evidence_id = ANY(v_roots) AND payload_sha256 IS NOT NULL;
            IF v_roots IS NOT NULL THEN
                PERFORM private.clear_evidence_erasure_payload(v_tenant, v_roots);
            END IF;
            UPDATE control.deletion_targets t SET erasure_principal_id = NULL
             WHERE t.tenant_id = v_tenant AND t.request_id = (v_item->>'request')::uuid
               AND t.kind = 'EVIDENCE' AND t.erasure_principal_id IS NOT NULL
               AND EXISTS (
                   SELECT FROM jsonb_to_recordset(v_item->'targets') AS x(kind text, id uuid)
                    WHERE x.kind = t.kind AND x.id = t.id
               );
        END IF;
    END LOOP;

    FOR v_item IN SELECT value FROM jsonb_array_elements(v_plan) LOOP
        v_tenant := (v_item->>'tenant')::uuid;
        PERFORM set_config('humaux.tenant_id', v_tenant::text, true);
        UPDATE control.erasure_replay_checkpoint SET active_targets = v_item->'typed' WHERE singleton;
        SELECT array_agg(id ORDER BY id) FILTER (WHERE kind = 'EVIDENCE') INTO v_roots
          FROM jsonb_to_recordset(v_item->'targets') AS x(kind text, id uuid);
        IF EXISTS (
            SELECT FROM jsonb_to_recordset(v_item->'targets') AS x(kind text, id uuid)
            JOIN private.memory_records m ON m.tenant_id = v_tenant AND m.memory_id = x.id
            WHERE x.kind = 'MEMORY'
        ) OR EXISTS (
            SELECT FROM jsonb_to_recordset(v_item->'targets') AS x(kind text, id uuid)
            WHERE x.kind = 'MEMORY' AND (
                EXISTS (SELECT FROM projection.private_memory_points WHERE tenant_id = v_tenant AND memory_id = x.id)
                OR EXISTS (SELECT FROM projection.memory_vectors WHERE tenant_id = v_tenant AND memory_id = x.id)
            )
        ) OR (v_roots IS NOT NULL AND NOT EXISTS (
            SELECT FROM private.evidence_closure_pg_census(v_tenant, (v_item->>'request')::uuid, v_roots)
            WHERE payload_cleared AND NOT request_fingerprint_pending
        )) THEN
            RAISE EXCEPTION 'ERASURE_REPLAY_CENSUS_UNPROVED' USING ERRCODE = '55000';
        END IF;
    END LOOP;

    UPDATE control.erasure_replay_checkpoint
       SET active_targets = NULL, verified_targets = COALESCE((
           SELECT jsonb_agg(DISTINCT t) FROM jsonb_array_elements(v_plan) p
                CROSS JOIN LATERAL jsonb_array_elements(p->'targets') t
       ), '[]'::jsonb)
     WHERE singleton;
    PERFORM set_config('synchronous_commit', 'on', true);
    RETURN 'ERASURE_REPLAY_VERIFIED';
END;
$$;
ALTER FUNCTION control.replay_erasure_journal(jsonb) OWNER TO role_migration_owner;
REVOKE ALL ON FUNCTION control.replay_erasure_journal(jsonb) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION control.replay_erasure_journal(jsonb) TO role_maintenance;
