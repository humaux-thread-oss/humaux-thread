-- ADR-0092 D-C / ADR-0062 E11: a retained key has either an active digest or a retirement event bound to the exact request.
ALTER TABLE control.operation_receipts
    ALTER COLUMN request_fingerprint DROP NOT NULL,
    ADD COLUMN fingerprint_retired_by uuid,
    ADD CONSTRAINT operation_receipt_fingerprint_state CHECK (
        (request_fingerprint IS NOT NULL AND fingerprint_retired_by IS NULL)
        OR (request_fingerprint IS NULL AND fingerprint_retired_by IS NOT NULL AND status = 'COMMITTED')
    );
ALTER TABLE control.usage_reservations
    ALTER COLUMN request_fingerprint DROP NOT NULL,
    ADD COLUMN fingerprint_retired_by uuid,
    ADD CONSTRAINT usage_reservation_fingerprint_state CHECK (
        (request_fingerprint IS NOT NULL AND fingerprint_retired_by IS NULL)
        OR (request_fingerprint IS NULL AND fingerprint_retired_by IS NOT NULL AND status = 'CONSUMED')
    );

CREATE OR REPLACE FUNCTION control.usage_reservation_transition() RETURNS trigger
LANGUAGE plpgsql SET search_path = pg_catalog, control AS $$
BEGIN
  IF TG_OP = 'INSERT' THEN
    IF NEW.fingerprint_retired_by IS NOT NULL THEN
      RAISE EXCEPTION 'reservation must start active' USING ERRCODE = '23514';
    END IF;
    RETURN NEW;
  END IF;
  IF current_user = 'role_migration_owner'
     AND OLD.status = 'CONSUMED' AND OLD.request_fingerprint IS NOT NULL
     AND NEW.request_fingerprint IS NULL AND OLD.fingerprint_retired_by IS NULL
     AND NEW.fingerprint_retired_by::text = current_setting('humaux.fingerprint_retirement_event', true)
     AND OLD.reservation_id::text = current_setting('humaux.fingerprint_retirement_reservation', true)
     AND (to_jsonb(NEW) - ARRAY['request_fingerprint','fingerprint_retired_by'])
         = (to_jsonb(OLD) - ARRAY['request_fingerprint','fingerprint_retired_by'])
     AND (CASE WHEN current_user = 'role_migration_owner' THEN EXISTS (
         SELECT FROM control.operation_receipts r
         JOIN control.audit_events a ON a.audit_event_id = r.fingerprint_retired_by AND a.tenant_id = r.tenant_id
         WHERE (r.tenant_id,r.reservation_id,r.request_id,r.principal_id,r.operation)
             = (OLD.tenant_id,OLD.reservation_id,OLD.request_id,OLD.principal_id,OLD.operation)
           AND a.audit_event_id = NEW.fingerprint_retired_by
           AND a.action = 'REQUEST_FINGERPRINT_RETIRED' AND a.result = 'OK'
           AND a.request_id = current_setting('humaux.evidence_purge_request', true)
           AND private.evidence_purge_root(r.evidence_id)
     ) ELSE false END) THEN
    RETURN NEW;
  END IF;
  IF ROW(NEW.reservation_id, NEW.request_id, NEW.tenant_id, NEW.principal_id,
         NEW.entitlement_key, NEW.window_start, NEW.operation, NEW.request_fingerprint,
         NEW.units, NEW.created_at, NEW.expires_at, NEW.fingerprint_retired_by)
     IS DISTINCT FROM
     ROW(OLD.reservation_id, OLD.request_id, OLD.tenant_id, OLD.principal_id,
         OLD.entitlement_key, OLD.window_start, OLD.operation, OLD.request_fingerprint,
         OLD.units, OLD.created_at, OLD.expires_at, OLD.fingerprint_retired_by)
     OR (OLD.status <> 'RESERVED' AND ROW(NEW.status, NEW.finished_at)
                                    IS DISTINCT FROM ROW(OLD.status, OLD.finished_at)) THEN
    RAISE EXCEPTION 'invalid usage reservation transition' USING ERRCODE = '23514';
  END IF;
  RETURN NEW;
END;
$$;
DROP TRIGGER usage_reservation_transition ON control.usage_reservations;
CREATE TRIGGER usage_reservation_transition BEFORE INSERT OR UPDATE ON control.usage_reservations
FOR EACH ROW EXECUTE FUNCTION control.usage_reservation_transition();

CREATE OR REPLACE FUNCTION control.check_operation_receipt() RETURNS trigger
LANGUAGE plpgsql SET search_path = pg_catalog, control, private, projection, ops
AS $$
BEGIN
  IF TG_OP = 'UPDATE' THEN
    IF current_user = 'role_migration_owner'
       AND OLD.status = 'COMMITTED' AND OLD.request_fingerprint IS NOT NULL
       AND NEW.request_fingerprint IS NULL AND OLD.fingerprint_retired_by IS NULL
       AND NEW.fingerprint_retired_by::text = current_setting('humaux.fingerprint_retirement_event', true)
       AND OLD.reservation_id::text = current_setting('humaux.fingerprint_retirement_reservation', true)
       AND (to_jsonb(NEW) - ARRAY['request_fingerprint','fingerprint_retired_by'])
           = (to_jsonb(OLD) - ARRAY['request_fingerprint','fingerprint_retired_by'])
       AND (CASE WHEN current_user = 'role_migration_owner' THEN EXISTS (
           SELECT FROM control.audit_events a
           WHERE a.audit_event_id = NEW.fingerprint_retired_by AND a.tenant_id = OLD.tenant_id
             AND a.action = 'REQUEST_FINGERPRINT_RETIRED' AND a.result = 'OK'
             AND a.request_id = current_setting('humaux.evidence_purge_request', true)
             AND private.evidence_purge_root(OLD.evidence_id)
       ) ELSE false END) THEN
      RETURN NEW;
    END IF;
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
  IF NEW.fingerprint_retired_by IS NOT NULL OR NEW.evidence_id IS NULL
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

CREATE OR REPLACE FUNCTION private.evidence_closure_fingerprint_pending(p_tenant uuid, p_roots uuid[])
RETURNS boolean LANGUAGE sql STABLE SECURITY INVOKER SET search_path = pg_catalog
AS $$
    SELECT EXISTS (
        SELECT FROM ops.outbox o JOIN control.operation_receipts r USING (tenant_id, commit_seq)
         WHERE o.tenant_id = p_tenant AND o.evidence_id = ANY(p_roots)
           AND o.event_type = 'EVIDENCE_ACCEPTED'
           AND NOT EXISTS (
               SELECT FROM control.usage_reservations u
               JOIN control.audit_events a
                 ON a.tenant_id = r.tenant_id AND a.audit_event_id = r.fingerprint_retired_by
                AND a.action = 'REQUEST_FINGERPRINT_RETIRED' AND a.result = 'OK'
               JOIN control.deletion_targets t
                 ON t.tenant_id = r.tenant_id AND t.request_id::text = a.request_id
                AND t.kind = 'EVIDENCE' AND t.id = o.evidence_id
               WHERE (u.tenant_id,u.request_id,u.reservation_id,u.principal_id,u.operation)
                   = (r.tenant_id,r.request_id,r.reservation_id,r.principal_id,r.operation)
                 AND r.status = 'COMMITTED' AND u.status = 'CONSUMED'
                 AND r.request_fingerprint IS NULL AND u.request_fingerprint IS NULL
                 AND u.fingerprint_retired_by = r.fingerprint_retired_by
           )
    );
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
