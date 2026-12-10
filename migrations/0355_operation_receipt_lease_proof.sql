-- §34.0.1: a committed receipt binds one real consumption, including during a rolling upgrade.
ALTER TABLE control.operation_receipts
  ALTER COLUMN reservation_id DROP NOT NULL,
  DROP CONSTRAINT operation_receipts_tenant_id_request_id_fkey,
  ADD COLUMN journal_event_id uuid UNIQUE,
  ADD COLUMN journal_occurred_at timestamptz,
  ADD COLUMN journal_window_start timestamptz,
  ADD CONSTRAINT operation_receipt_charge_source CHECK (
    (reservation_id IS NOT NULL AND num_nonnulls(journal_event_id,journal_occurred_at,journal_window_start)=0)
    OR (reservation_id IS NULL AND num_nonnulls(journal_event_id,journal_occurred_at,journal_window_start)=3)
  );

ALTER TABLE ops.usage_journal
  ALTER COLUMN request_fingerprint DROP NOT NULL,
  ADD COLUMN fingerprint_retired_by uuid,
  ADD CONSTRAINT usage_journal_fingerprint_state CHECK (
    (request_fingerprint IS NOT NULL AND fingerprint_retired_by IS NULL)
    OR (request_fingerprint IS NULL AND fingerprint_retired_by IS NOT NULL)
  );

ALTER TABLE control.erasure_retirement_proofs
  ALTER COLUMN reservation_id DROP NOT NULL,
  ADD COLUMN journal_event_id uuid UNIQUE,
  ADD CONSTRAINT erasure_retirement_charge_source CHECK (num_nonnulls(reservation_id,journal_event_id)=1);
ALTER TABLE control.recovered_usage_keys
  ALTER COLUMN reservation_id DROP NOT NULL,
  ADD COLUMN journal_event_id uuid UNIQUE,
  ADD CONSTRAINT recovered_usage_charge_source CHECK (num_nonnulls(reservation_id,journal_event_id)=1);

-- No lifetime FK to the partitioned journal. The immutable receipt retains the
-- proven coordinates after a separately authorized settled partition retirement.
CREATE FUNCTION control.check_operation_receipt_journal() RETURNS trigger
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog AS $$
DECLARE
  j ops.usage_journal%ROWTYPE;
BEGIN
  IF NEW.journal_event_id IS NULL THEN
    IF EXISTS (SELECT FROM ops.usage_journal existing
         WHERE (existing.tenant_id,existing.operation_id)=(NEW.tenant_id,NEW.request_id)) THEN
      RAISE EXCEPTION 'receipt has two charge sources' USING ERRCODE='23514';
    END IF;
    RETURN NEW;
  END IF;
  PERFORM control.assert_quota_lease_scope(NEW.tenant_id);
  SELECT * INTO STRICT j FROM ops.usage_journal
    WHERE tenant_id=NEW.tenant_id AND operation_id=NEW.request_id;
  IF NEW.operation NOT IN ('remember.put','memory.note_put') OR NEW.reservation_id IS NOT NULL
    OR NEW.journal_occurred_at IS NOT NULL OR NEW.journal_window_start IS NOT NULL
    OR (j.event_id,j.principal_id,j.operation,j.request_fingerprint,j.charge_class)
       IS DISTINCT FROM (NEW.journal_event_id,NEW.principal_id,NEW.operation,NEW.request_fingerprint,'ORDINARY'::text)
    OR j.fingerprint_retired_by IS NOT NULL
    OR EXISTS (SELECT FROM control.usage_reservations u
      WHERE (u.tenant_id,u.request_id)=(NEW.tenant_id,NEW.request_id))
    OR EXISTS (SELECT FROM control.recovered_usage_keys k
      WHERE (k.tenant_id,k.request_id)=(NEW.tenant_id,NEW.request_id)) THEN
    RAISE EXCEPTION 'receipt requires one matching active journal charge' USING ERRCODE='23514';
  END IF;
  NEW.journal_occurred_at := j.occurred_at;
  NEW.journal_window_start := j.window_start;
  RETURN NEW;
EXCEPTION WHEN no_data_found OR too_many_rows THEN
  RAISE EXCEPTION 'receipt requires one matching active journal charge' USING ERRCODE='23514';
END;
$$;
ALTER FUNCTION control.check_operation_receipt_journal() OWNER TO role_migration_owner;
REVOKE ALL ON FUNCTION control.check_operation_receipt_journal() FROM PUBLIC;
CREATE TRIGGER operation_receipt_journal_integrity BEFORE INSERT ON control.operation_receipts
FOR EACH ROW EXECUTE FUNCTION control.check_operation_receipt_journal();

CREATE OR REPLACE FUNCTION control.check_operation_receipt() RETURNS trigger
LANGUAGE plpgsql SET search_path = pg_catalog, control, private, projection, ops
AS $$
BEGIN
  IF TG_OP = 'UPDATE' THEN
    IF current_user = 'role_migration_owner'
       AND OLD.status = 'COMMITTED' AND OLD.request_fingerprint IS NOT NULL
       AND NEW.request_fingerprint IS NULL AND OLD.fingerprint_retired_by IS NULL
       AND NEW.fingerprint_retired_by::text = current_setting('humaux.fingerprint_retirement_event', true)
       AND COALESCE(OLD.reservation_id,OLD.journal_event_id)::text = current_setting('humaux.fingerprint_retirement_reservation', true)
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
     OR (NEW.journal_event_id IS NULL AND NOT EXISTS (
       SELECT 1 FROM control.usage_reservations r
       WHERE r.reservation_id=NEW.reservation_id AND r.tenant_id=NEW.tenant_id
         AND r.principal_id=NEW.principal_id AND r.request_id=NEW.request_id
         AND r.operation=NEW.operation AND r.request_fingerprint=NEW.request_fingerprint
         AND r.status='CONSUMED' AND r.units=1 AND r.finished_at IS NOT NULL
     )) THEN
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

CREATE FUNCTION control.retire_receipt_journal_fingerprint() RETURNS trigger
LANGUAGE plpgsql SET search_path = pg_catalog AS $$
BEGIN
  IF current_user = 'role_migration_owner'
     AND OLD.request_fingerprint IS NOT NULL AND OLD.fingerprint_retired_by IS NULL
     AND NEW.request_fingerprint IS NULL
     AND NEW.fingerprint_retired_by::text = current_setting('humaux.fingerprint_retirement_event', true)
     AND OLD.event_id::text = current_setting('humaux.fingerprint_retirement_reservation', true)
     AND (to_jsonb(NEW) - ARRAY['request_fingerprint','fingerprint_retired_by'])
         = (to_jsonb(OLD) - ARRAY['request_fingerprint','fingerprint_retired_by'])
     AND (CASE WHEN current_user = 'role_migration_owner' THEN EXISTS (
         SELECT FROM control.operation_receipts r
         JOIN control.audit_events a ON (a.tenant_id,a.audit_event_id)=(r.tenant_id,r.fingerprint_retired_by)
         WHERE (r.tenant_id,r.request_id,r.principal_id,r.operation,r.journal_event_id,
                r.journal_occurred_at,r.journal_window_start) =
               (OLD.tenant_id,OLD.operation_id,OLD.principal_id,OLD.operation,OLD.event_id,
                OLD.occurred_at,OLD.window_start)
           AND r.request_fingerprint IS NULL AND r.fingerprint_retired_by=NEW.fingerprint_retired_by
           AND a.action='REQUEST_FINGERPRINT_RETIRED' AND a.result='OK'
           AND a.request_id=current_setting('humaux.evidence_purge_request',true)
           AND private.evidence_purge_root(r.evidence_id)
     ) ELSE false END) THEN
    RETURN NEW;
  END IF;
  RAISE EXCEPTION 'usage journal accounting facts are immutable' USING ERRCODE='23514';
END;
$$;
ALTER FUNCTION control.retire_receipt_journal_fingerprint() OWNER TO role_migration_owner;
REVOKE ALL ON FUNCTION control.retire_receipt_journal_fingerprint() FROM PUBLIC;
CREATE TRIGGER retire_receipt_journal_fingerprint BEFORE UPDATE ON ops.usage_journal
FOR EACH ROW WHEN (
  OLD.operation IN ('remember.put','memory.note_put')
  OR NEW.operation IN ('remember.put','memory.note_put')
  OR OLD.fingerprint_retired_by IS DISTINCT FROM NEW.fingerprint_retired_by
)
EXECUTE FUNCTION control.retire_receipt_journal_fingerprint();

-- The previous gateway binary can still reserve BMO for both receipt-metered operations.
CREATE OR REPLACE TRIGGER reject_legacy_pin_after_journal BEFORE INSERT ON control.usage_reservations
FOR EACH ROW WHEN (NEW.operation IN (
  'memory.pin', 'memory.unpin', 'memory.bind', 'memory.unbind', 'memory.confirm', 'memory.reject',
  'memory.supersede', 'memory.restore', 'memory.archive', 'memory.unarchive', 'memory.correct',
  'remember.put', 'memory.note_put'
))
EXECUTE FUNCTION control.reject_legacy_pin_after_journal();

CREATE FUNCTION private.retire_operation_receipt_journal(
  r control.operation_receipts, p_event uuid, p_request uuid
) RETURNS void LANGUAGE plpgsql SECURITY INVOKER SET search_path = pg_catalog
SET humaux.fingerprint_retirement_event = ''
SET humaux.fingerprint_retirement_reservation = ''
AS $$
BEGIN
  PERFORM set_config('humaux.fingerprint_retirement_event',p_event::text,true);
  PERFORM set_config('humaux.fingerprint_retirement_reservation',r.journal_event_id::text,true);
  UPDATE control.operation_receipts
     SET request_fingerprint=NULL,fingerprint_retired_by=p_event
   WHERE tenant_id=r.tenant_id AND journal_event_id=r.journal_event_id
     AND request_fingerprint=r.request_fingerprint AND evidence_id=r.evidence_id;
  IF NOT FOUND THEN RAISE SQLSTATE 'P0325'; END IF;
  UPDATE ops.usage_journal
     SET request_fingerprint=NULL,fingerprint_retired_by=p_event
   WHERE (tenant_id,operation_id,event_id,occurred_at,window_start,principal_id,operation,request_fingerprint) =
         (r.tenant_id,r.request_id,r.journal_event_id,r.journal_occurred_at,r.journal_window_start,
          r.principal_id,r.operation,r.request_fingerprint)
     AND charge_class='ORDINARY';
  IF NOT FOUND THEN RAISE SQLSTATE 'P0325'; END IF;
  IF private.erasure_replay_scratch() THEN RETURN; END IF;
  INSERT INTO control.erasure_retirement_proofs
    (tenant_id,principal_id,scope_kind,scope_id,operation,idempotency_key,request_id,
     journal_event_id,retirement_event,deletion_request,manifest_hash,evidence_id,
     entitlement_key,window_start,units,finished_at)
  SELECT r.tenant_id,r.principal_id,r.scope_kind,r.scope_id,r.operation,r.idempotency_key,r.request_id,
         r.journal_event_id,p_event,d.deletion_request_id,d.manifest_hash,r.evidence_id,
         'mcp.billable_operations.per_period',r.journal_window_start,1,r.journal_occurred_at
    FROM control.deletion_requests d
    JOIN control.deletion_targets t ON (t.tenant_id,t.request_id,t.kind,t.id)=
         (d.tenant_id,d.deletion_request_id,'EVIDENCE',r.evidence_id)
   WHERE (d.tenant_id,d.deletion_request_id)=(r.tenant_id,p_request)
     AND d.scope_kind='EVIDENCE_CLOSURE' AND d.logical_deleted_at IS NOT NULL AND d.confirm_token_id IS NOT NULL;
  IF NOT FOUND THEN RAISE SQLSTATE 'P0325'; END IF;
  -- Keep request occupancy after an authorized settled partition is removed.
  INSERT INTO control.recovered_usage_keys
    (tenant_id,request_id,principal_id,operation,scope_kind,scope_id,retirement_event,journal_event_id)
  VALUES (r.tenant_id,r.request_id,r.principal_id,r.operation,r.scope_kind,r.scope_id,p_event,r.journal_event_id);
END;
$$;
ALTER FUNCTION private.retire_operation_receipt_journal(control.operation_receipts,uuid,uuid) OWNER TO role_migration_owner;
REVOKE ALL ON FUNCTION private.retire_operation_receipt_journal(control.operation_receipts,uuid,uuid) FROM PUBLIC;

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

            IF v_receipt.journal_event_id IS NOT NULL THEN
                IF NOT EXISTS (
                    SELECT FROM control.deletion_targets t
                    JOIN private.evidence_objects e ON (e.tenant_id,e.evidence_id)=(t.tenant_id,t.id)
                    JOIN ops.outbox o ON (o.tenant_id,o.commit_seq,o.evidence_id)=(t.tenant_id,v_receipt.commit_seq,t.id)
                    JOIN projection.stream_log s ON (s.tenant_id,s.commit_seq)=(o.tenant_id,o.commit_seq)
                    WHERE (t.tenant_id,t.request_id,t.kind,t.id,t.erasure_principal_id) =
                          (v_tenant,p_request,'EVIDENCE',v_receipt.evidence_id,v_receipt.principal_id)
                      AND v_receipt.user_id=v_request.requested_by AND e.origin_class='AuthenticatedAgent'
                      AND e.origin_principal_id=t.erasure_principal_id
                      AND e.visibility_class='USER_PRIVATE' AND e.visibility_user_id=v_receipt.user_id
                      AND o.event_type='EVIDENCE_ACCEPTED'
                      AND (s.scope_kind,s.scope_id,s.domain,s.projection_kind,s.projection_version,s.stream_seq) =
                          (v_receipt.scope_kind,v_receipt.scope_id,v_receipt.domain,v_receipt.projection_kind,
                           v_receipt.projection_version,v_receipt.stream_seq)
                      AND NOT EXISTS (
                          SELECT FROM control.operation_receipts other
                          WHERE other.tenant_id=v_tenant AND other.request_id<>v_receipt.request_id
                            AND (other.evidence_id=t.id OR other.commit_seq=v_receipt.commit_seq)
                      )
                ) THEN
                    RAISE SQLSTATE 'P0325';
                END IF;
                IF v_retirement_event IS NULL THEN
                    INSERT INTO control.audit_events (tenant_id,actor_type,action,resource_type,result,request_id)
                    VALUES (v_tenant,'system','REQUEST_FINGERPRINT_RETIRED','deletion_request','OK',p_request::text)
                    RETURNING audit_event_id INTO v_retirement_event;
                END IF;
                PERFORM private.retire_operation_receipt_journal(v_receipt,v_retirement_event,p_request);
                CONTINUE;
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
                       WHERE other.tenant_id = r.tenant_id AND other.request_id <> r.request_id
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
           AND NOT EXISTS (
               SELECT FROM control.erasure_retirement_proofs p
               JOIN control.audit_events a ON (a.tenant_id,a.audit_event_id)=(p.tenant_id,p.retirement_event)
               JOIN control.deletion_targets t
                 ON (t.tenant_id,t.request_id,t.kind,t.id)=(p.tenant_id,p.deletion_request,'EVIDENCE',o.evidence_id)
               JOIN control.recovered_usage_keys k ON (k.tenant_id,k.request_id,k.journal_event_id,k.retirement_event) =
                    (p.tenant_id,p.request_id,p.journal_event_id,p.retirement_event)
               WHERE (p.tenant_id,p.request_id,p.journal_event_id,p.retirement_event) =
                     (r.tenant_id,r.request_id,r.journal_event_id,r.fingerprint_retired_by)
                 AND r.request_fingerprint IS NULL AND r.status='COMMITTED'
                 AND a.action='REQUEST_FINGERPRINT_RETIRED' AND a.result='OK'
                 AND a.request_id=p.deletion_request::text
                 AND NOT EXISTS (SELECT FROM ops.usage_journal j
                   WHERE (j.tenant_id,j.operation_id)=(p.tenant_id,p.request_id)
                     AND (j.event_id,j.occurred_at,j.request_fingerprint,j.fingerprint_retired_by)
                         IS DISTINCT FROM (p.journal_event_id,p.finished_at,NULL::text,p.retirement_event))
           )
    );
$$;


ALTER FUNCTION private.reconcile_erasure_retirement(control.erasure_retirement_proofs,control.erasure_journal_v2)
  RENAME TO reconcile_legacy_erasure_retirement;

CREATE FUNCTION private.reconcile_erasure_retirement(
  p control.erasure_retirement_proofs, p_record control.erasure_journal_v2
) RETURNS void LANGUAGE plpgsql SECURITY INVOKER SET search_path = pg_catalog
SET humaux.evidence_purge_request = ''
AS $$
DECLARE
  r control.operation_receipts%ROWTYPE;
  j ops.usage_journal%ROWTYPE;
BEGIN
  IF p.reservation_id IS NOT NULL THEN
    IF EXISTS (SELECT FROM ops.usage_journal prior_charge
        WHERE (prior_charge.tenant_id,prior_charge.operation_id)=(p.tenant_id,p.request_id))
      OR EXISTS (SELECT FROM control.operation_receipts prior_receipt
        WHERE prior_receipt.journal_event_id IS NOT NULL AND prior_receipt.tenant_id=p.tenant_id
          AND (prior_receipt.request_id=p.request_id OR
            (prior_receipt.principal_id,prior_receipt.scope_kind,prior_receipt.scope_id,prior_receipt.operation,prior_receipt.idempotency_key)=
            (p.principal_id,p.scope_kind,p.scope_id,p.operation,p.idempotency_key))) THEN
      RAISE EXCEPTION 'ERASURE_RETIREMENT_SETTLEMENT_UNPROVED' USING ERRCODE='23514';
    END IF;
    PERFORM private.reconcile_legacy_erasure_retirement(p,p_record);
    RETURN;
  END IF;
  SELECT * INTO r FROM control.operation_receipts
   WHERE journal_event_id=p.journal_event_id OR
         (tenant_id,principal_id,scope_kind,scope_id,operation,idempotency_key) =
         (p.tenant_id,p.principal_id,p.scope_kind,p.scope_id,p.operation,p.idempotency_key)
   FOR UPDATE;
  SELECT * INTO j FROM ops.usage_journal
   WHERE event_id=p.journal_event_id OR (tenant_id,operation_id)=(p.tenant_id,p.request_id)
   FOR UPDATE;
  IF EXISTS (SELECT FROM control.usage_reservations u
      WHERE (u.tenant_id,u.request_id)=(p.tenant_id,p.request_id)) THEN
    RAISE EXCEPTION 'ERASURE_RETIREMENT_SETTLEMENT_UNPROVED' USING ERRCODE='23514';
  END IF;
  IF r.tenant_id IS NULL AND j.tenant_id IS NULL THEN RETURN; END IF;
  IF (r.tenant_id,r.principal_id,r.scope_kind,r.scope_id,r.operation,r.idempotency_key,
      r.request_id,r.journal_event_id,r.journal_occurred_at,r.journal_window_start,r.status)
     IS DISTINCT FROM
     (p.tenant_id,p.principal_id,p.scope_kind,p.scope_id,p.operation,p.idempotency_key,
      p.request_id,p.journal_event_id,p.finished_at,p.window_start,'COMMITTED'::text)
     OR (j.tenant_id,j.principal_id,j.operation,j.operation_id,j.event_id,
         j.occurred_at,j.window_start,j.charge_class)
        IS DISTINCT FROM (p.tenant_id,p.principal_id,p.operation,p.request_id,p.journal_event_id,
                          p.finished_at,p.window_start,'ORDINARY'::text)
     OR EXISTS (SELECT FROM ops.usage_journal d WHERE (d.tenant_id,d.operation_id)=(p.tenant_id,p.request_id)
          AND (d.event_id,d.occurred_at) IS DISTINCT FROM (p.journal_event_id,p.finished_at)) THEN
    RAISE EXCEPTION 'ERASURE_RETIREMENT_SETTLEMENT_UNPROVED' USING ERRCODE='23514';
  END IF;
  IF (SELECT sha256(convert_to('humaux.deletion.manifest.v1' || chr(10),'UTF8')
        || string_agg(convert_to(kind,'UTF8') || decode('00','hex') || uuid_send(id),
                      ''::bytea ORDER BY kind COLLATE "C",id))
      FROM private.erasure_replay_candidates(p.tenant_id,p_record,'[]'::jsonb))
     IS DISTINCT FROM p.manifest_hash THEN
    RAISE EXCEPTION 'ERASURE_RETIREMENT_TARGET_UNPROVED' USING ERRCODE='23514';
  END IF;
  IF r.fingerprint_retired_by=p.retirement_event AND j.fingerprint_retired_by=p.retirement_event
     AND r.request_fingerprint IS NULL AND j.request_fingerprint IS NULL THEN
    IF r.evidence_id IS NULL THEN RETURN; END IF;
  ELSIF r.fingerprint_retired_by IS NULL AND j.fingerprint_retired_by IS NULL
        AND r.request_fingerprint=j.request_fingerprint AND r.evidence_id=p.evidence_id THEN
    INSERT INTO control.audit_events
      (audit_event_id,tenant_id,actor_type,action,resource_type,result,request_id)
    VALUES (p.retirement_event,p.tenant_id,'system','REQUEST_FINGERPRINT_RETIRED',
            'deletion_request','OK',p.deletion_request::text);
    PERFORM set_config('humaux.evidence_purge_request',p.deletion_request::text,true);
    PERFORM private.retire_operation_receipt_journal(r,p.retirement_event,p.deletion_request);
  ELSE
    RAISE EXCEPTION 'ERASURE_RETIREMENT_PAIR_UNPROVED' USING ERRCODE='23514';
  END IF;
  IF r.evidence_id IS DISTINCT FROM p.evidence_id
     OR EXISTS (SELECT FROM private.artifacts WHERE artifact_id=p.evidence_id)
     OR NOT private.evidence_purge_root(p.evidence_id)
     OR NOT EXISTS (SELECT FROM ops.outbox o WHERE (o.tenant_id,o.commit_seq,o.evidence_id,o.event_type) =
        (r.tenant_id,r.commit_seq,p.evidence_id,'EVIDENCE_ACCEPTED')) THEN
    RAISE EXCEPTION 'ERASURE_RETIREMENT_TARGET_UNPROVED' USING ERRCODE='23514';
  END IF;
  PERFORM private.clear_evidence_erasure_payload(p.tenant_id,ARRAY[p.evidence_id]);
  UPDATE control.operation_receipts SET evidence_id=NULL
   WHERE tenant_id=p.tenant_id AND journal_event_id=p.journal_event_id;
END;
$$;
ALTER FUNCTION private.reconcile_erasure_retirement(control.erasure_retirement_proofs,control.erasure_journal_v2)
  OWNER TO role_migration_owner;
REVOKE ALL ON FUNCTION private.reconcile_erasure_retirement(control.erasure_retirement_proofs,control.erasure_journal_v2)
  FROM PUBLIC;

CREATE OR REPLACE FUNCTION control.stage_scratch_retirements(p_proofs jsonb, p_records jsonb) RETURNS void
LANGUAGE plpgsql SECURITY INVOKER SET search_path = pg_catalog
SET timezone = 'UTC'
SET bytea_output = 'hex'
SET humaux.tenant_id = ''
AS $$
DECLARE
    c control.erasure_replay_checkpoint%ROWTYPE;
    p control.erasure_retirement_proofs%ROWTYPE;
    r control.erasure_journal_v2%ROWTYPE;
    item jsonb;
BEGIN
    IF NOT private.erasure_replay_scratch() THEN
        RAISE EXCEPTION 'ERASURE_REPLAY_REQUIRES_SCRATCH' USING ERRCODE = '42501';
    END IF;
    SELECT * INTO STRICT c FROM control.erasure_replay_checkpoint WHERE singleton FOR UPDATE;
    IF jsonb_typeof(p_proofs) IS DISTINCT FROM 'array'
       OR c.active_targets IS NOT NULL
       OR private.verify_erasure_journal_v2(
           p_records, c.backup_generation, c.backup_record_no, c.backup_sha256,
           c.cutover_generation, c.cutover_record_no, c.cutover_sha256, c.confirmations
       ) IS DISTINCT FROM true THEN
        RAISE EXCEPTION 'ERASURE_RETIREMENT_JOURNAL_UNPROVED' USING ERRCODE = '23514';
    END IF;
    FOR item IN SELECT value FROM jsonb_array_elements(p_proofs) LOOP
        p := jsonb_populate_record(NULL::control.erasure_retirement_proofs, item);
        SELECT * INTO r FROM jsonb_populate_recordset(NULL::control.erasure_journal_v2, p_records) x
         WHERE x.request_id = p.deletion_request;
        IF (item IS DISTINCT FROM to_jsonb(p) AND item IS DISTINCT FROM jsonb_strip_nulls(to_jsonb(p)))
           OR EXISTS (SELECT FROM jsonb_each(to_jsonb(p)-ARRAY['reservation_id','journal_event_id']) attr
                       WHERE attr.value='null'::jsonb)
           OR num_nonnulls(p.reservation_id,p.journal_event_id)<>1
           OR (p.journal_event_id IS NOT NULL AND (p.operation NOT IN ('remember.put','memory.note_put')
               OR p.entitlement_key<>'mcp.billable_operations.per_period'))
           OR p.units IS DISTINCT FROM 1 OR NOT isfinite(p.finished_at)
           OR r.scope_kind IS DISTINCT FROM 'EVIDENCE_CLOSURE'
           OR r.manifest_sha256 IS DISTINCT FROM p.manifest_hash
           OR NOT r.typed_targets @> jsonb_build_array(jsonb_build_object(
                'kind', 'EVIDENCE', 'sha256', private.erasure_journal_v2_target_hash('EVIDENCE', p.evidence_id)))
           OR NOT EXISTS (SELECT FROM control.tenants WHERE tenant_id = p.tenant_id) THEN
            RAISE EXCEPTION 'ERASURE_RETIREMENT_PROOF_UNPROVED' USING ERRCODE = '23514';
        END IF;
        PERFORM set_config('humaux.tenant_id', p.tenant_id::text, true);
        UPDATE control.erasure_replay_checkpoint SET active_targets = r.typed_targets WHERE singleton;
        PERFORM private.reconcile_erasure_retirement(p, r);
        INSERT INTO control.recovered_operation_keys VALUES (
            p.tenant_id, p.principal_id, p.scope_kind, p.scope_id, p.operation, p.idempotency_key, p.retirement_event
        ) ON CONFLICT DO NOTHING;
        INSERT INTO control.recovered_usage_keys
            (tenant_id,request_id,principal_id,operation,scope_kind,scope_id,reservation_id,retirement_event,journal_event_id)
        VALUES (
            p.tenant_id,p.request_id,p.principal_id,p.operation,p.scope_kind,p.scope_id,p.reservation_id,p.retirement_event,p.journal_event_id
        ) ON CONFLICT DO NOTHING;
        IF NOT EXISTS (
            SELECT FROM control.recovered_operation_keys v WHERE
              ROW(v.tenant_id, v.principal_id, v.scope_kind, v.scope_id, v.operation, v.idempotency_key, v.retirement_event) =
              ROW(p.tenant_id, p.principal_id, p.scope_kind, p.scope_id, p.operation, p.idempotency_key, p.retirement_event)
        ) OR NOT EXISTS (
            SELECT FROM control.recovered_usage_keys v WHERE
              ROW(v.tenant_id,v.request_id,v.principal_id,v.operation,v.scope_kind,v.scope_id,v.reservation_id,v.retirement_event,v.journal_event_id)
              IS NOT DISTINCT FROM
              ROW(p.tenant_id,p.request_id,p.principal_id,p.operation,p.scope_kind,p.scope_id,p.reservation_id,p.retirement_event,p.journal_event_id)
        ) THEN
            RAISE EXCEPTION 'ERASURE_RETIREMENT_OCCUPANCY_CONFLICT' USING ERRCODE = '23514';
        END IF;
    END LOOP;
    UPDATE control.erasure_replay_checkpoint SET active_targets = NULL WHERE singleton;
END;
$$;
