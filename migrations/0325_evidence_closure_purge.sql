-- ADR-0092 D-C: the original evidence_objects identity remains the FK target.
ALTER TABLE private.evidence_objects
    ALTER COLUMN evidence_kind DROP NOT NULL,
    ALTER COLUMN payload_sha256 DROP NOT NULL,
    ALTER COLUMN data_class DROP NOT NULL,
    ALTER COLUMN origin_class DROP NOT NULL,
    ALTER COLUMN visibility_class DROP NOT NULL,
    ALTER COLUMN reasoning_domain_id DROP NOT NULL,
    ADD CONSTRAINT evidence_objects_live_or_anchor CHECK (
        (payload_sha256 IS NOT NULL AND evidence_kind IS NOT NULL AND data_class IS NOT NULL
         AND origin_class IS NOT NULL AND visibility_class IS NOT NULL AND reasoning_domain_id IS NOT NULL)
        OR
        (payload_sha256 IS NULL AND evidence_kind IS NULL AND data_class IS NULL
         AND origin_class IS NULL AND origin_principal_id IS NULL AND origin_connector_id IS NULL
         AND visibility_class IS NULL AND visibility_user_id IS NULL AND visibility_workspace_id IS NULL
         AND reasoning_domain_id IS NULL)
    );

CREATE FUNCTION private.evidence_purge_root(p_evidence uuid) RETURNS boolean
LANGUAGE sql STABLE SECURITY INVOKER SET search_path = pg_catalog
AS $$
    SELECT current_user = 'role_migration_owner' AND EXISTS (
        SELECT 1 FROM control.deletion_targets t
        JOIN control.deletion_requests r
          ON (r.tenant_id, r.deletion_request_id) = (t.tenant_id, t.request_id)
        WHERE t.tenant_id = NULLIF(current_setting('humaux.tenant_id', true), '')::uuid
          AND t.request_id = NULLIF(current_setting('humaux.evidence_purge_request', true), '')::uuid
          AND t.kind = 'EVIDENCE' AND t.id = p_evidence
          AND r.scope_kind = 'EVIDENCE_CLOSURE' AND r.confirm_token_id IS NOT NULL
          AND r.logical_deleted_at IS NOT NULL AND r.completed_at IS NULL
    );
$$;
ALTER FUNCTION private.evidence_purge_root(uuid) OWNER TO role_migration_owner;
REVOKE ALL ON FUNCTION private.evidence_purge_root(uuid) FROM PUBLIC;

CREATE POLICY evidence_objects_purge_owner ON private.evidence_objects
    TO role_migration_owner
    USING (tenant_id = NULLIF(current_setting('humaux.tenant_id', true), '')::uuid
           AND private.evidence_purge_root(evidence_id))
    WITH CHECK (tenant_id = NULLIF(current_setting('humaux.tenant_id', true), '')::uuid
                AND payload_sha256 IS NULL AND private.evidence_purge_root(evidence_id));
CREATE POLICY evidence_objects_anchor_hidden ON private.evidence_objects AS RESTRICTIVE
    USING (payload_sha256 IS NOT NULL OR current_user = 'role_migration_owner');
CREATE POLICY events_purge_owner ON private.events TO role_migration_owner
    USING (private.evidence_purge_root(event_id)) WITH CHECK (false);
-- ADR-0063 D-E: existing leaves must have the same policy set as the parent.
SELECT control.partition_adopt_leaf('EVENTS', inhrelid::regclass)
  FROM pg_catalog.pg_inherits WHERE inhparent = 'private.events'::regclass
 ORDER BY inhrelid;
CREATE POLICY artifacts_purge_owner ON private.artifacts TO role_migration_owner
    USING (private.evidence_purge_root(artifact_id)) WITH CHECK (false);
CREATE POLICY evidence_sources_purge_owner ON private.evidence_sources TO role_migration_owner
    USING (tenant_id = NULLIF(current_setting('humaux.tenant_id', true), '')::uuid
           AND private.evidence_purge_root(evidence_id)) WITH CHECK (false);

CREATE FUNCTION private.guard_erased_evidence_anchor() RETURNS trigger
LANGUAGE plpgsql SECURITY INVOKER SET search_path = pg_catalog
AS $$
BEGIN
    IF TG_OP = 'UPDATE' AND OLD.payload_sha256 IS NULL THEN
        RAISE EXCEPTION 'erased Evidence anchor is immutable' USING ERRCODE = '23514';
    END IF;
    IF NEW.payload_sha256 IS NOT NULL THEN
        RETURN NEW;
    END IF;
    IF TG_OP <> 'UPDATE' OR current_user <> 'role_migration_owner' THEN
        RAISE EXCEPTION 'Evidence erasure requires the purge owner' USING ERRCODE = '42501';
    END IF;
    IF NOT private.evidence_purge_root(OLD.evidence_id)
       OR (NEW.evidence_id, NEW.tenant_id, NEW.occurred_at, NEW.observed_at, NEW.created_at)
          IS DISTINCT FROM (OLD.evidence_id, OLD.tenant_id, OLD.occurred_at, OLD.observed_at, OLD.created_at) THEN
        RAISE EXCEPTION 'Evidence erasure is outside the frozen request' USING ERRCODE = '42501';
    END IF;
    RETURN NEW;
END;
$$;
ALTER FUNCTION private.guard_erased_evidence_anchor() OWNER TO role_migration_owner;
REVOKE ALL ON FUNCTION private.guard_erased_evidence_anchor() FROM PUBLIC;
CREATE TRIGGER evidence_anchor_purge_guard BEFORE INSERT OR UPDATE ON private.evidence_objects
    FOR EACH ROW EXECUTE FUNCTION private.guard_erased_evidence_anchor();

-- ADR-0062 E11 and ADR-0092 D-C preserve the identity backing the original outbox proof.
CREATE OR REPLACE FUNCTION private.event_identity_release() RETURNS trigger
LANGUAGE plpgsql SECURITY INVOKER SET search_path = pg_catalog
AS $$
BEGIN
    IF current_user = 'role_migration_owner' THEN
        IF private.evidence_purge_root(OLD.event_id) THEN
            RETURN NULL;
        END IF;
    END IF;
    DELETE FROM private.event_identity WHERE event_id = OLD.event_id;
    RETURN NULL;
END;
$$;

-- ADR-0092 D-C / issue #73: the retained accounting binding still carries the original-argument digest.
CREATE FUNCTION private.evidence_closure_fingerprint_pending(p_tenant uuid, p_roots uuid[])
RETURNS boolean LANGUAGE sql STABLE SECURITY INVOKER SET search_path = pg_catalog
AS $$
    SELECT EXISTS (
        SELECT FROM ops.outbox o JOIN control.operation_receipts r USING (tenant_id, commit_seq)
         WHERE o.tenant_id = p_tenant AND o.evidence_id = ANY(p_roots)
           AND o.event_type = 'EVIDENCE_ACCEPTED'
    );
$$;
ALTER FUNCTION private.evidence_closure_fingerprint_pending(uuid,uuid[]) OWNER TO role_migration_owner;
REVOKE ALL ON FUNCTION private.evidence_closure_fingerprint_pending(uuid,uuid[]) FROM PUBLIC;

-- ADR-0092 D-B: a recorded PostgreSQL payload step cannot stand in for complete D-C evidence.
CREATE FUNCTION private.guard_evidence_closure_completion() RETURNS trigger
LANGUAGE plpgsql SECURITY INVOKER SET search_path = pg_catalog
AS $$
BEGIN
    IF current_user <> 'role_migration_owner'
       OR current_setting('humaux.tenant_id', true) IS DISTINCT FROM OLD.tenant_id::text THEN
        RAISE EXCEPTION 'deletion request cannot be completed' USING ERRCODE = '23514';
    END IF;
    IF EXISTS (
        SELECT FROM ops.deletion_plan_steps s
         WHERE s.tenant_id = OLD.tenant_id AND s.deletion_request_id = OLD.deletion_request_id
           AND s.step = 'AUTHORITY_ROWS' AND s.detail = 'REQUEST_FINGERPRINT_PENDING'
    ) OR (
        OLD.logical_deleted_at IS NOT NULL AND OLD.confirm_token_id IS NOT NULL
        AND private.evidence_closure_fingerprint_pending(OLD.tenant_id, ARRAY(
            SELECT t.id FROM control.deletion_targets t
             WHERE t.tenant_id = OLD.tenant_id AND t.request_id = OLD.deletion_request_id
               AND t.kind = 'EVIDENCE'
        ))
    ) THEN
        RAISE EXCEPTION 'deletion request cannot be completed' USING ERRCODE = '23514';
    END IF;
    RETURN NEW;
END;
$$;
ALTER FUNCTION private.guard_evidence_closure_completion() OWNER TO role_migration_owner;
REVOKE ALL ON FUNCTION private.guard_evidence_closure_completion() FROM PUBLIC;

CREATE TRIGGER evidence_closure_completion_guard BEFORE UPDATE ON control.deletion_requests
    FOR EACH ROW WHEN (
        (OLD.scope_kind = 'EVIDENCE_CLOSURE' OR NEW.scope_kind = 'EVIDENCE_CLOSURE')
        AND (NEW.completed_at IS NOT NULL OR NEW.state IN ('COMPLETED','PARTIAL_CANNOT_ERASE','FAILED'))
    ) EXECUTE FUNCTION private.guard_evidence_closure_completion();

CREATE FUNCTION private.evidence_closure_pg_census(p_tenant uuid, p_request uuid, p_roots uuid[])
RETURNS TABLE (payload_cleared boolean, request_fingerprint_pending boolean)
LANGUAGE sql STABLE SECURITY INVOKER SET search_path = pg_catalog
AS $$
    SELECT (SELECT count(*) FROM private.evidence_objects e
             WHERE e.tenant_id = p_tenant AND e.evidence_id = ANY(p_roots)
               AND jsonb_strip_nulls(to_jsonb(e))
                   - ARRAY['evidence_id','tenant_id','occurred_at','observed_at','created_at'] = '{}'::jsonb)
                 = cardinality(p_roots)
       AND NOT EXISTS (SELECT FROM private.events WHERE event_id = ANY(p_roots))
       AND NOT EXISTS (SELECT FROM private.artifacts WHERE artifact_id = ANY(p_roots))
       AND NOT EXISTS (SELECT FROM private.artifact_parts WHERE tenant_id = p_tenant AND artifact_id = ANY(p_roots))
       AND NOT EXISTS (SELECT FROM private.evidence_sources WHERE tenant_id = p_tenant AND evidence_id = ANY(p_roots))
       AND NOT EXISTS (SELECT FROM private.evidence_task_runs WHERE tenant_id = p_tenant AND evidence_id = ANY(p_roots))
       AND NOT EXISTS (SELECT FROM private.evidence_subjects WHERE tenant_id = p_tenant AND evidence_id = ANY(p_roots))
       AND NOT EXISTS (SELECT FROM private.evidence_affects WHERE tenant_id = p_tenant AND evidence_id = ANY(p_roots))
       AND NOT EXISTS (SELECT FROM private.evidence_projects WHERE tenant_id = p_tenant AND evidence_id = ANY(p_roots))
       AND NOT EXISTS (SELECT FROM private.observations WHERE tenant_id = p_tenant AND evidence_id = ANY(p_roots))
       AND NOT EXISTS (SELECT FROM private.processing_runs WHERE tenant_id = p_tenant AND evidence_id = ANY(p_roots))
       AND NOT EXISTS (SELECT FROM private.distill_candidates
                        WHERE tenant_id = p_tenant AND source_evidence_id = ANY(p_roots))
       AND NOT EXISTS (SELECT FROM private.evidence_edges WHERE child_evidence_id = ANY(p_roots))
       AND NOT EXISTS (SELECT FROM control.operation_receipts WHERE tenant_id = p_tenant AND evidence_id = ANY(p_roots))
       AND NOT EXISTS (SELECT FROM control.deletion_targets WHERE tenant_id = p_tenant AND request_id = p_request
                        AND kind = 'EVIDENCE' AND erasure_principal_id IS NOT NULL)
       AND NOT EXISTS (
           SELECT FROM control.deletion_targets t
            JOIN private.memory_records m ON (m.tenant_id, m.memory_id) = (t.tenant_id, t.id)
            WHERE t.tenant_id = p_tenant AND t.request_id = p_request AND t.kind = 'MEMORY'
       ) AS payload_cleared,
       private.evidence_closure_fingerprint_pending(p_tenant, p_roots) AS request_fingerprint_pending;
$$;
ALTER FUNCTION private.evidence_closure_pg_census(uuid,uuid,uuid[]) OWNER TO role_migration_owner;
REVOKE ALL ON FUNCTION private.evidence_closure_pg_census(uuid,uuid,uuid[]) FROM PUBLIC;

CREATE FUNCTION private.purge_evidence_closure(p_request uuid) RETURNS text
LANGUAGE plpgsql SECURITY INVOKER SET search_path = pg_catalog
SET humaux.evidence_purge_request = ''
SET humaux.user_id = ''
SET humaux.preserve_note_anchors = ''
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
            UPDATE private.memory_version_anchors SET erased_derivation_identity = v_identity, live_derivation_identity = NULL
             WHERE tenant_id = v_tenant AND memory_id = v_target.memory_id;
            DELETE FROM private.memory_records WHERE tenant_id = v_tenant AND memory_id = v_target.memory_id;
            IF NOT FOUND OR ops.append_memory_lifecycle(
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
ALTER FUNCTION private.purge_evidence_closure(uuid) OWNER TO role_migration_owner;
REVOKE ALL ON FUNCTION private.purge_evidence_closure(uuid) FROM PUBLIC;


-- ADR-0092 D-C requires one maintenance entry point for the supported deletion scopes.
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

-- Baseline §72.2.1 requires the original argument digest for consumed reservation retries.
CREATE OR REPLACE FUNCTION control.check_operation_receipt() RETURNS trigger
LANGUAGE plpgsql SET search_path = pg_catalog, control, private, projection, ops
AS $$
BEGIN
  IF TG_OP = 'UPDATE' THEN
    IF OLD.evidence_id IS NOT NULL AND NEW.evidence_id IS NULL
       AND (to_jsonb(NEW) - 'evidence_id') = (to_jsonb(OLD) - 'evidence_id')
       AND (NOT EXISTS (SELECT 1 FROM private.evidence_objects WHERE evidence_id=OLD.evidence_id)
            OR CASE WHEN current_user = 'role_migration_owner' THEN
                 private.evidence_purge_root(OLD.evidence_id) AND EXISTS (
                     SELECT FROM private.evidence_objects e WHERE e.tenant_id = OLD.tenant_id
                       AND e.evidence_id = OLD.evidence_id AND e.payload_sha256 IS NULL
                 )
               ELSE false END) THEN
      RETURN NEW;
    END IF;
    RAISE EXCEPTION 'operation receipts are immutable' USING ERRCODE='23514';
  END IF;
  NEW.committed_at := clock_timestamp();
  IF NEW.evidence_id IS NULL
     -- Retain scalar historical routing after workspace deletion. A lifetime FK
     -- would block that deletion; prove the current tenant/workspace at insertion.
     OR (NEW.scope_kind='workspace' AND NOT EXISTS (
       SELECT 1 FROM control.workspaces w
       WHERE w.tenant_id=NEW.tenant_id AND w.workspace_id=NEW.workspace_id
     ))
     OR COALESCE(NEW.user_id, '00000000-0000-0000-0000-000000000000'::uuid)
        IS DISTINCT FROM NULLIF(current_setting('humaux.user_id', true), '')::uuid
     OR NOT EXISTS (
       SELECT 1 FROM control.usage_reservations r
       WHERE r.reservation_id=NEW.reservation_id AND r.tenant_id=NEW.tenant_id
         AND r.principal_id=NEW.principal_id AND r.request_id=NEW.request_id
         AND r.operation=NEW.operation AND r.request_fingerprint=NEW.request_fingerprint
         AND r.status='CONSUMED' AND r.units=1 AND r.finished_at IS NOT NULL
     ) THEN
    RAISE EXCEPTION 'receipt requires the matching consumed reservation' USING ERRCODE='23514';
  END IF;
  IF NOT EXISTS (
    SELECT 1 FROM private.evidence_objects e
    JOIN ops.outbox o ON o.tenant_id=e.tenant_id AND o.evidence_id=e.evidence_id
    JOIN projection.stream_log s ON s.tenant_id=o.tenant_id AND s.commit_seq=o.commit_seq
    WHERE e.evidence_id=NEW.evidence_id AND e.tenant_id=NEW.tenant_id
      AND ((e.origin_principal_id=NEW.principal_id AND e.origin_class='AuthenticatedAgent')
           OR EXISTS (SELECT 1 FROM private.evidence_sources src
                      WHERE src.tenant_id=e.tenant_id AND src.evidence_id=e.evidence_id
                        AND src.owner_user_id=NEW.user_id)
           OR EXISTS (SELECT 1 FROM private.identity_note_materializations n
                      JOIN private.memory_records m
                        ON m.tenant_id=n.tenant_id AND m.memory_id=n.output_memory_id
                      WHERE n.tenant_id=e.tenant_id AND n.evidence_id=e.evidence_id
                        AND m.note_kind IS NOT NULL AND m.note_id=m.memory_id
                        AND m.status='active' AND m.archived_at IS NULL))
      AND o.event_type='EVIDENCE_ACCEPTED' AND o.commit_seq=NEW.commit_seq
      AND s.scope_kind=NEW.scope_kind AND s.scope_id=NEW.scope_id AND s.domain=NEW.domain
      AND s.projection_kind=NEW.projection_kind AND s.projection_version=NEW.projection_version
      AND s.stream_seq=NEW.stream_seq AND s.state<>'TOMBSTONED'
  ) OR NOT EXISTS (
    SELECT 1 FROM control.audit_events a
    WHERE a.audit_event_id=NEW.audit_event_id AND a.tenant_id=NEW.tenant_id
      AND a.actor_id=NEW.principal_id::text AND a.action='MCP_REQUEST_FINISHED'
      AND a.resource_id=NEW.operation AND a.result='OK' AND a.request_id=NEW.request_id::text
  ) THEN
    RAISE EXCEPTION 'receipt requires matching committed business and audit references' USING ERRCODE='23514';
  END IF;
  RETURN NEW;
END;
$$;
