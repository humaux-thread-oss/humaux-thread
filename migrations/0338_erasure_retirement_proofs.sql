-- ADR-0121 D-E.1 G2: publish the minimum evidence from the same transaction as the pair transition.
CREATE TABLE control.erasure_retirement_proofs (
    ordinal bigint GENERATED ALWAYS AS IDENTITY (CACHE 1) PRIMARY KEY,
    tenant_id uuid NOT NULL,
    principal_id uuid NOT NULL,
    scope_kind text NOT NULL CHECK (scope_kind IN ('tenant', 'workspace')),
    scope_id uuid NOT NULL,
    operation text NOT NULL CHECK (operation ~ '^[a-z][a-z0-9_.]{0,95}$'),
    idempotency_key text NOT NULL CHECK (idempotency_key ~ '^[A-Za-z0-9._:-]{1,128}$'),
    request_id uuid NOT NULL,
    reservation_id uuid NOT NULL UNIQUE,
    retirement_event uuid NOT NULL,
    deletion_request uuid NOT NULL,
    manifest_hash bytea NOT NULL CHECK (octet_length(manifest_hash) = 32),
    evidence_id uuid NOT NULL,
    entitlement_key text NOT NULL,
    window_start timestamptz NOT NULL,
    units bigint NOT NULL CHECK (units = 1),
    finished_at timestamptz NOT NULL CHECK (isfinite(finished_at)),
    CHECK (scope_kind <> 'tenant' OR scope_id = tenant_id)
);

CREATE TABLE control.recovered_operation_keys (
    tenant_id uuid NOT NULL,
    principal_id uuid NOT NULL,
    scope_kind text NOT NULL CHECK (scope_kind IN ('tenant', 'workspace')),
    scope_id uuid NOT NULL,
    operation text NOT NULL,
    idempotency_key text NOT NULL,
    retirement_event uuid NOT NULL,
    PRIMARY KEY (tenant_id, principal_id, scope_kind, scope_id, operation, idempotency_key)
);

CREATE TABLE control.recovered_usage_keys (
    tenant_id uuid NOT NULL,
    request_id uuid NOT NULL,
    principal_id uuid NOT NULL,
    operation text NOT NULL,
    scope_kind text NOT NULL CHECK (scope_kind IN ('tenant', 'workspace')),
    scope_id uuid NOT NULL,
    reservation_id uuid NOT NULL UNIQUE,
    retirement_event uuid NOT NULL,
    PRIMARY KEY (tenant_id, request_id)
);

ALTER TABLE control.erasure_retirement_proofs OWNER TO role_migration_owner;
ALTER TABLE control.recovered_operation_keys OWNER TO role_migration_owner;
ALTER TABLE control.recovered_usage_keys OWNER TO role_migration_owner;
ALTER TABLE control.erasure_retirement_proofs ENABLE ROW LEVEL SECURITY;
ALTER TABLE control.recovered_operation_keys ENABLE ROW LEVEL SECURITY;
ALTER TABLE control.recovered_usage_keys ENABLE ROW LEVEL SECURITY;
ALTER TABLE control.erasure_retirement_proofs FORCE ROW LEVEL SECURITY;
ALTER TABLE control.recovered_operation_keys FORCE ROW LEVEL SECURITY;
ALTER TABLE control.recovered_usage_keys FORCE ROW LEVEL SECURITY;

CREATE POLICY erasure_retirement_proofs_tenant ON control.erasure_retirement_proofs
    TO role_migration_owner
    USING (tenant_id = NULLIF(current_setting('humaux.tenant_id', true), '')::uuid)
    WITH CHECK (tenant_id = NULLIF(current_setting('humaux.tenant_id', true), '')::uuid);
CREATE POLICY recovered_operation_keys_tenant ON control.recovered_operation_keys
    TO role_migration_owner, role_gateway
    USING (tenant_id = NULLIF(current_setting('humaux.tenant_id', true), '')::uuid)
    WITH CHECK (tenant_id = NULLIF(current_setting('humaux.tenant_id', true), '')::uuid);
CREATE POLICY recovered_usage_keys_tenant ON control.recovered_usage_keys
    TO role_migration_owner, role_gateway
    USING (tenant_id = NULLIF(current_setting('humaux.tenant_id', true), '')::uuid)
    WITH CHECK (tenant_id = NULLIF(current_setting('humaux.tenant_id', true), '')::uuid);
REVOKE ALL ON control.erasure_retirement_proofs, control.recovered_operation_keys,
    control.recovered_usage_keys FROM PUBLIC, role_gateway, role_maintenance, role_private_worker,
    role_consolidation_worker, role_public_worker, role_retrieval_worker, role_batch_issuer,
    role_admin, role_health_reader;
GRANT SELECT ON control.recovered_operation_keys, control.recovered_usage_keys TO role_gateway;

CREATE FUNCTION private.capture_erasure_retirement() RETURNS trigger
LANGUAGE plpgsql SECURITY INVOKER SET search_path = pg_catalog
AS $$
BEGIN
    IF current_user <> 'role_migration_owner' THEN
        RAISE EXCEPTION 'ERASURE_RETIREMENT_REQUIRES_OWNER' USING ERRCODE = '42501';
    END IF;
    IF private.erasure_replay_scratch() THEN
        RETURN NEW;
    END IF;
    INSERT INTO control.erasure_retirement_proofs
        (tenant_id, principal_id, scope_kind, scope_id, operation, idempotency_key, request_id,
         reservation_id, retirement_event, deletion_request, manifest_hash, evidence_id,
         entitlement_key, window_start, units, finished_at)
    SELECT r.tenant_id, r.principal_id, r.scope_kind, r.scope_id, r.operation, r.idempotency_key,
           r.request_id, r.reservation_id, r.fingerprint_retired_by, d.deletion_request_id,
           d.manifest_hash, r.evidence_id, NEW.entitlement_key, NEW.window_start, NEW.units, NEW.finished_at
    FROM control.operation_receipts r
    JOIN control.audit_events a ON (a.tenant_id, a.audit_event_id) = (r.tenant_id, r.fingerprint_retired_by)
    JOIN control.deletion_requests d ON d.tenant_id = r.tenant_id AND d.deletion_request_id::text = a.request_id
    JOIN control.deletion_targets t ON (t.tenant_id, t.request_id, t.kind, t.id) =
        (d.tenant_id, d.deletion_request_id, 'EVIDENCE', r.evidence_id)
    WHERE (r.tenant_id, r.principal_id, r.request_id, r.reservation_id, r.operation) =
          (NEW.tenant_id, NEW.principal_id, NEW.request_id, NEW.reservation_id, NEW.operation)
      AND r.status = 'COMMITTED' AND NEW.status = 'CONSUMED'
      AND r.request_fingerprint IS NULL AND r.fingerprint_retired_by = NEW.fingerprint_retired_by
      AND a.action = 'REQUEST_FINGERPRINT_RETIRED' AND a.result = 'OK'
      AND d.scope_kind = 'EVIDENCE_CLOSURE' AND d.logical_deleted_at IS NOT NULL
      AND d.confirm_token_id IS NOT NULL;
    IF NOT FOUND THEN
        RAISE EXCEPTION 'ERASURE_RETIREMENT_PAIR_UNPROVED' USING ERRCODE = '23514';
    END IF;
    RETURN NEW;
END;
$$;
ALTER FUNCTION private.capture_erasure_retirement() OWNER TO role_migration_owner;
REVOKE ALL ON FUNCTION private.capture_erasure_retirement() FROM PUBLIC;
CREATE TRIGGER capture_erasure_retirement AFTER UPDATE OF fingerprint_retired_by ON control.usage_reservations
    FOR EACH ROW WHEN (OLD.fingerprint_retired_by IS NULL AND NEW.fingerprint_retired_by IS NOT NULL)
    EXECUTE FUNCTION private.capture_erasure_retirement();

CREATE FUNCTION private.reconcile_erasure_retirement(
    p control.erasure_retirement_proofs, p_record control.erasure_journal_v2
) RETURNS void LANGUAGE plpgsql SECURITY INVOKER SET search_path = pg_catalog
SET humaux.evidence_purge_request = ''
SET humaux.fingerprint_retirement_event = ''
SET humaux.fingerprint_retirement_reservation = ''
AS $$
DECLARE
    r control.operation_receipts%ROWTYPE;
    u control.usage_reservations%ROWTYPE;
BEGIN
    SELECT * INTO r FROM control.operation_receipts
     WHERE reservation_id = p.reservation_id OR
           (tenant_id, principal_id, scope_kind, scope_id, operation, idempotency_key) =
           (p.tenant_id, p.principal_id, p.scope_kind, p.scope_id, p.operation, p.idempotency_key)
     FOR UPDATE;
    SELECT * INTO u FROM control.usage_reservations
     WHERE reservation_id = p.reservation_id OR (tenant_id, request_id) = (p.tenant_id, p.request_id)
     FOR UPDATE;
    IF r.reservation_id IS NULL AND u.reservation_id IS NULL THEN
        RETURN;
    END IF;
    IF ROW(r.tenant_id, r.principal_id, r.scope_kind, r.scope_id, r.operation, r.idempotency_key,
           r.reservation_id, r.request_id, r.status) IS DISTINCT FROM
       ROW(p.tenant_id, p.principal_id, p.scope_kind, p.scope_id, p.operation, p.idempotency_key,
           p.reservation_id, p.request_id, 'COMMITTED'::text)
       OR ROW(u.tenant_id, u.principal_id, u.operation, u.reservation_id, u.request_id,
              u.entitlement_key, u.window_start, u.units, u.finished_at, u.status) IS DISTINCT FROM
          ROW(p.tenant_id, p.principal_id, p.operation, p.reservation_id, p.request_id,
              p.entitlement_key, p.window_start, p.units, p.finished_at, 'CONSUMED'::text)
       OR EXISTS (SELECT FROM control.operation_receipts duplicate
                  WHERE duplicate.reservation_id <> p.reservation_id
                  AND (duplicate.tenant_id, duplicate.principal_id, duplicate.scope_kind,
                       duplicate.scope_id, duplicate.operation, duplicate.idempotency_key) =
                      (p.tenant_id, p.principal_id, p.scope_kind, p.scope_id, p.operation, p.idempotency_key))
       OR EXISTS (SELECT FROM control.usage_reservations duplicate
                  WHERE duplicate.reservation_id <> p.reservation_id
                  AND (duplicate.tenant_id, duplicate.request_id) = (p.tenant_id, p.request_id)) THEN
        RAISE EXCEPTION 'ERASURE_RETIREMENT_SETTLEMENT_UNPROVED' USING ERRCODE = '23514';
    END IF;
    IF (SELECT sha256(convert_to('humaux.deletion.manifest.v1' || chr(10), 'UTF8')
               || string_agg(convert_to(kind, 'UTF8') || decode('00','hex') || uuid_send(id),
                             ''::bytea ORDER BY kind COLLATE "C", id))
        FROM private.erasure_replay_candidates(p.tenant_id, p_record, '[]'::jsonb))
        IS DISTINCT FROM p.manifest_hash THEN
        RAISE EXCEPTION 'ERASURE_RETIREMENT_TARGET_UNPROVED' USING ERRCODE = '23514';
    END IF;
    IF r.fingerprint_retired_by = p.retirement_event AND u.fingerprint_retired_by = p.retirement_event
       AND r.request_fingerprint IS NULL AND u.request_fingerprint IS NULL THEN
        IF r.evidence_id IS NULL THEN
            RETURN;
        END IF;
    ELSIF r.fingerprint_retired_by IS NULL AND u.fingerprint_retired_by IS NULL
          AND r.request_fingerprint IS NOT NULL AND r.request_fingerprint = u.request_fingerprint
          AND r.evidence_id = p.evidence_id THEN
        INSERT INTO control.audit_events
            (audit_event_id, tenant_id, actor_type, action, resource_type, result, request_id)
        VALUES (p.retirement_event, p.tenant_id, 'system', 'REQUEST_FINGERPRINT_RETIRED',
                'deletion_request', 'OK', p.deletion_request::text);
        PERFORM set_config('humaux.evidence_purge_request', p.deletion_request::text, true);
        PERFORM set_config('humaux.fingerprint_retirement_event', p.retirement_event::text, true);
        PERFORM set_config('humaux.fingerprint_retirement_reservation', p.reservation_id::text, true);
        UPDATE control.operation_receipts SET request_fingerprint = NULL, fingerprint_retired_by = p.retirement_event
         WHERE reservation_id = p.reservation_id;
        UPDATE control.usage_reservations SET request_fingerprint = NULL, fingerprint_retired_by = p.retirement_event
         WHERE reservation_id = p.reservation_id;
    ELSE
        RAISE EXCEPTION 'ERASURE_RETIREMENT_PAIR_UNPROVED' USING ERRCODE = '23514';
    END IF;

    IF r.evidence_id IS DISTINCT FROM p.evidence_id
       OR EXISTS (SELECT FROM private.artifacts WHERE artifact_id = p.evidence_id)
       OR NOT private.evidence_purge_root(p.evidence_id)
       OR NOT EXISTS (SELECT FROM ops.outbox o WHERE (o.tenant_id,o.commit_seq,o.evidence_id,o.event_type) =
          (r.tenant_id,r.commit_seq,p.evidence_id,'EVIDENCE_ACCEPTED')) THEN
        RAISE EXCEPTION 'ERASURE_RETIREMENT_TARGET_UNPROVED' USING ERRCODE = '23514';
    END IF;
    PERFORM private.clear_evidence_erasure_payload(p.tenant_id, ARRAY[p.evidence_id]);
    UPDATE control.operation_receipts SET evidence_id = NULL WHERE reservation_id = p.reservation_id;
END;
$$;
ALTER FUNCTION private.reconcile_erasure_retirement(control.erasure_retirement_proofs, control.erasure_journal_v2)
    OWNER TO role_migration_owner;
REVOKE ALL ON FUNCTION private.reconcile_erasure_retirement(control.erasure_retirement_proofs, control.erasure_journal_v2)
    FROM PUBLIC;

CREATE FUNCTION control.stage_scratch_retirements(p_proofs jsonb, p_records jsonb) RETURNS void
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
        IF item IS DISTINCT FROM to_jsonb(p)
           OR EXISTS (SELECT FROM jsonb_each(item) attr WHERE attr.value = 'null'::jsonb)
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
        INSERT INTO control.recovered_usage_keys VALUES (
            p.tenant_id, p.request_id, p.principal_id, p.operation, p.scope_kind, p.scope_id, p.reservation_id, p.retirement_event
        ) ON CONFLICT DO NOTHING;
        IF NOT EXISTS (
            SELECT FROM control.recovered_operation_keys v WHERE
              ROW(v.tenant_id, v.principal_id, v.scope_kind, v.scope_id, v.operation, v.idempotency_key, v.retirement_event) =
              ROW(p.tenant_id, p.principal_id, p.scope_kind, p.scope_id, p.operation, p.idempotency_key, p.retirement_event)
        ) OR NOT EXISTS (
            SELECT FROM control.recovered_usage_keys v WHERE
              ROW(v.tenant_id, v.request_id, v.principal_id, v.operation, v.scope_kind, v.scope_id, v.reservation_id, v.retirement_event) =
              ROW(p.tenant_id, p.request_id, p.principal_id, p.operation, p.scope_kind, p.scope_id, p.reservation_id, p.retirement_event)
        ) THEN
            RAISE EXCEPTION 'ERASURE_RETIREMENT_OCCUPANCY_CONFLICT' USING ERRCODE = '23514';
        END IF;
    END LOOP;
    UPDATE control.erasure_replay_checkpoint SET active_targets = NULL WHERE singleton;
END;
$$;
ALTER FUNCTION control.stage_scratch_retirements(jsonb, jsonb) OWNER TO role_migration_owner;
REVOKE ALL ON FUNCTION control.stage_scratch_retirements(jsonb, jsonb) FROM PUBLIC;
