-- ADR-0092 D-B: the completion transition and the second receipt share one commit.
CREATE TABLE control.erasure_complete_receipts (
    request_id uuid PRIMARY KEY,
    tenant_id uuid NOT NULL,
    manifest_sha256 bytea NOT NULL CHECK (octet_length(manifest_sha256) = 32),
    fence_sha256 bytea NOT NULL CHECK (octet_length(fence_sha256) = 32),
    issued_at timestamptz NOT NULL
);
ALTER TABLE control.erasure_complete_receipts OWNER TO role_migration_owner;
ALTER TABLE control.erasure_complete_receipts ENABLE ROW LEVEL SECURITY;
ALTER TABLE control.erasure_complete_receipts FORCE ROW LEVEL SECURITY;
CREATE POLICY erasure_complete_receipts_tenant ON control.erasure_complete_receipts
    TO role_migration_owner
    USING (tenant_id = NULLIF(current_setting('humaux.tenant_id', true), '')::uuid)
    WITH CHECK (tenant_id = NULLIF(current_setting('humaux.tenant_id', true), '')::uuid);
REVOKE ALL ON control.erasure_complete_receipts FROM PUBLIC, role_gateway, role_maintenance,
    role_private_worker, role_consolidation_worker, role_public_worker, role_retrieval_worker,
    role_batch_issuer, role_admin, role_health_reader;

CREATE FUNCTION private.require_erasure_complete_receipt() RETURNS trigger
LANGUAGE plpgsql SECURITY INVOKER SET search_path = pg_catalog
AS $$
BEGIN
    IF current_user <> 'role_migration_owner' OR NOT EXISTS (
        SELECT FROM control.erasure_complete_receipts r
         WHERE (r.request_id, r.tenant_id, r.manifest_sha256, r.issued_at)
             = (NEW.deletion_request_id, NEW.tenant_id, NEW.manifest_hash, NEW.completed_at)
    ) THEN
        RAISE EXCEPTION 'deletion request cannot be completed'
            USING ERRCODE = '23514', DETAIL = 'SECOND_RECEIPT_PROOF_MISSING';
    END IF;
    RETURN NEW;
END;
$$;
ALTER FUNCTION private.require_erasure_complete_receipt() OWNER TO role_migration_owner;
REVOKE ALL ON FUNCTION private.require_erasure_complete_receipt() FROM PUBLIC;

CREATE TRIGGER require_erasure_complete_receipt
BEFORE UPDATE ON control.deletion_requests
FOR EACH ROW WHEN ((OLD.scope_kind IN ('MEMORY','EVIDENCE_CLOSURE')
    OR NEW.scope_kind IN ('MEMORY','EVIDENCE_CLOSURE')) AND NEW.state = 'COMPLETED')
EXECUTE FUNCTION private.require_erasure_complete_receipt();

CREATE FUNCTION control.prune_scratch_erasure_journal(
    p_records jsonb, p_confirmations uuid[], p_generation uuid, p_through bigint,
    p_head bytea, p_archive_ledger jsonb
) RETURNS bigint
LANGUAGE plpgsql SECURITY INVOKER SET search_path = pg_catalog
SET timezone = 'UTC'
SET bytea_output = 'hex'
AS $$
DECLARE
    v_head control.erasure_journal_v2_head%ROWTYPE;
    v_removed bigint;
BEGIN
    IF current_user <> 'role_migration_owner'
       OR NOT starts_with(current_database(), 'humaux_thread_ci_')
       OR NOT EXISTS (SELECT FROM pg_roles WHERE rolname = session_user AND rolsuper)
       OR current_setting('listen_addresses') <> '' OR inet_server_addr() IS NOT NULL
       OR NOT EXISTS (SELECT FROM pg_database d WHERE d.datname = current_database()
                      AND shobj_description(d.oid, 'pg_database') = 'humaux-dr-01a-synthetic')
       OR current_setting('fsync') <> 'on' OR current_setting('archive_mode') <> 'off' THEN
        RAISE EXCEPTION 'ERASURE_PRUNING_REQUIRES_DISPOSABLE_SOURCE' USING ERRCODE = '42501';
    END IF;

    SELECT * INTO STRICT v_head FROM control.erasure_journal_v2_head WHERE singleton FOR UPDATE;
    IF p_through < 1 OR private.verify_erasure_journal_v2(
        p_records, p_generation, p_through, p_head, v_head.generation,
        v_head.record_no, v_head.record_sha256, p_confirmations
    ) IS DISTINCT FROM true THEN
        RAISE EXCEPTION 'ERASURE_PRUNING_CHAIN_UNPROVED' USING ERRCODE = '23514';
    END IF;
    IF jsonb_typeof(p_archive_ledger) IS DISTINCT FROM 'array'
       OR EXISTS (
           SELECT FROM control.erasure_ledger l
           JOIN jsonb_populate_recordset(NULL::control.erasure_journal_v2, p_records) r
             ON r.request_id = l.request_id AND r.record_no <= p_through
           WHERE NOT EXISTS (
               SELECT FROM jsonb_populate_recordset(NULL::control.erasure_ledger, p_archive_ledger) a
                WHERE a = l
           )
       ) THEN
        RAISE EXCEPTION 'ERASURE_PRUNING_LEDGER_UNPROVED' USING ERRCODE = '23514';
    END IF;
    DELETE FROM control.erasure_journal_v2 j
     USING jsonb_populate_recordset(NULL::control.erasure_journal_v2, p_records) r
     WHERE j = r AND r.generation = p_generation AND r.record_no <= p_through;
    GET DIAGNOSTICS v_removed = ROW_COUNT;
    PERFORM set_config('synchronous_commit', 'on', true);
    RETURN v_removed;
END;
$$;
ALTER FUNCTION control.prune_scratch_erasure_journal(jsonb,uuid[],uuid,bigint,bytea,jsonb)
    OWNER TO role_migration_owner;
REVOKE ALL ON FUNCTION control.prune_scratch_erasure_journal(jsonb,uuid[],uuid,bigint,bytea,jsonb) FROM PUBLIC;

CREATE FUNCTION control.complete_scratch_erasure(
    p_request uuid, p_records jsonb, p_confirmations uuid[],
    p_restore bytea, p_clearance bytea, p_drain bytea
) RETURNS jsonb
LANGUAGE plpgsql SECURITY INVOKER SET search_path = pg_catalog
SET bytea_output = 'hex'
AS $$
DECLARE
    r control.deletion_requests%ROWTYPE;
    h control.erasure_journal_v2_head%ROWTYPE;
    j control.erasure_journal_v2%ROWTYPE;
    v_targets text[];
    v_missing text[] := ARRAY[]::text[];
    v_receipt control.erasure_complete_receipts%ROWTYPE;
BEGIN
    IF current_user <> 'role_migration_owner'
       OR NOT starts_with(current_database(), 'humaux_thread_ci_')
       OR NOT EXISTS (SELECT FROM pg_roles WHERE rolname = session_user AND rolsuper)
       OR current_setting('listen_addresses') <> '' OR inet_server_addr() IS NOT NULL
       OR NOT EXISTS (SELECT FROM pg_database d WHERE d.datname = current_database()
                      AND shobj_description(d.oid, 'pg_database') = 'humaux-dr-01a-synthetic') THEN
        RAISE EXCEPTION 'ERASURE_COMPLETION_REQUIRES_DISPOSABLE_SOURCE' USING ERRCODE = '42501';
    END IF;
    SELECT * INTO r FROM control.deletion_requests WHERE deletion_request_id = p_request FOR UPDATE;
    IF NOT FOUND OR r.scope_kind NOT IN ('MEMORY','EVIDENCE_CLOSURE') OR r.logical_deleted_at IS NULL THEN
        RETURN jsonb_build_object('outcome','HOLD','missing',ARRAY['COMMITTED_CONFIRMATION']);
    END IF;
    IF r.state = 'COMPLETED' THEN
        SELECT * INTO v_receipt FROM control.erasure_complete_receipts WHERE request_id = p_request;
        IF NOT FOUND THEN
            RETURN jsonb_build_object('outcome','HOLD','missing',ARRAY['SECOND_RECEIPT_PROOF_MISSING']);
        END IF;
        RETURN jsonb_build_object('outcome','erasure-complete','receipt',to_jsonb(v_receipt));
    ELSIF r.completed_at IS NOT NULL THEN
        RETURN jsonb_build_object('outcome','HOLD','missing',ARRAY['REQUEST_NOT_PENDING']);
    END IF;

    SELECT * INTO STRICT h FROM control.erasure_journal_v2_head WHERE singleton FOR UPDATE;
    SELECT * INTO j FROM jsonb_populate_recordset(NULL::control.erasure_journal_v2, p_records)
        WHERE request_id = p_request;
    SELECT array_agg(DISTINCT encode(sha256(uuid_send(id)), 'hex')
                     ORDER BY encode(sha256(uuid_send(id)), 'hex'))
      INTO v_targets FROM control.deletion_targets WHERE tenant_id = r.tenant_id AND request_id = p_request;
    IF current_setting('fsync') <> 'on' OR r.confirm_token_id IS NULL
       OR (j.scope_kind, j.manifest_sha256, j.confirmed_at_micros) IS DISTINCT FROM
          (r.scope_kind, r.manifest_hash, (extract(epoch FROM r.logical_deleted_at) * 1000000)::bigint)
       OR private.verify_erasure_journal_v2(p_records, h.generation, h.record_no,
            h.record_sha256, h.generation, h.record_no, h.record_sha256, p_confirmations) IS DISTINCT FROM true
       OR NOT EXISTS (SELECT FROM control.erasure_ledger
                      WHERE request_id = p_request AND scope_kind = r.scope_kind
                        AND confirmed_at = r.logical_deleted_at AND target_sha256 = v_targets) THEN
        v_missing := array_append(v_missing, 'DURABLE_JOURNAL');
    END IF;
    IF NOT EXISTS (
        SELECT FROM ops.deletion_plan_steps s WHERE s.deletion_request_id = p_request AND s.tenant_id = r.tenant_id
          AND s.step = 'AUTHORITY_ROWS' AND s.outcome = 'DONE' AND s.detail IS NULL
    ) THEN
        v_missing := array_append(v_missing, 'PHYSICAL_PURGE');
    END IF;
    IF EXISTS (
        SELECT FROM control.deletion_targets t WHERE t.tenant_id = r.tenant_id AND t.request_id = p_request
          AND t.kind = 'MEMORY' AND (
            EXISTS (SELECT FROM private.memory_records m WHERE (m.tenant_id,m.memory_id) = (t.tenant_id,t.id))
            OR EXISTS (SELECT FROM projection.private_memory_points m WHERE (m.tenant_id,m.memory_id) = (t.tenant_id,t.id))
            OR EXISTS (SELECT FROM projection.memory_vectors m WHERE (m.tenant_id,m.memory_id) = (t.tenant_id,t.id))
          )
    ) OR (r.scope_kind = 'EVIDENCE_CLOSURE' AND NOT EXISTS (
        SELECT FROM private.evidence_closure_pg_census(r.tenant_id, p_request, ARRAY(
            SELECT id FROM control.deletion_targets WHERE tenant_id = r.tenant_id
              AND request_id = p_request AND kind = 'EVIDENCE'
        )) WHERE payload_cleared AND NOT request_fingerprint_pending
    )) THEN
        v_missing := array_append(v_missing, 'LIVE_CENSUS');
    END IF;
    IF octet_length(p_clearance) IS DISTINCT FROM 32 THEN
        v_missing := array_append(v_missing, 'EFFECTIVE_COPY_CLEARANCE');
    END IF;
    IF octet_length(p_drain) IS DISTINCT FROM 32 THEN
        v_missing := array_append(v_missing, 'OLD_WORK_FENCE');
    END IF;
    IF octet_length(p_restore) IS DISTINCT FROM 32 THEN
        v_missing := array_append(v_missing, 'ALL_GENERATION_RESTORE');
    END IF;
    IF cardinality(v_missing) > 0 THEN
        RETURN jsonb_build_object('outcome','HOLD','first_receipt','erasure-accepted','missing',v_missing);
    END IF;

    INSERT INTO control.erasure_complete_receipts VALUES (
        p_request, r.tenant_id, r.manifest_hash,
        sha256(uuid_send(h.generation) || int8send(h.record_no) || h.record_sha256 || p_restore || p_clearance || p_drain),
        clock_timestamp()
    ) RETURNING * INTO v_receipt;
    UPDATE control.deletion_requests SET state = 'COMPLETED', completed_at = v_receipt.issued_at
     WHERE deletion_request_id = p_request;
    PERFORM set_config('synchronous_commit', 'on', true);
    RETURN jsonb_build_object('outcome','erasure-complete','receipt',to_jsonb(v_receipt));
END;
$$;
ALTER FUNCTION control.complete_scratch_erasure(uuid,jsonb,uuid[],bytea,bytea,bytea) OWNER TO role_migration_owner;
REVOKE ALL ON FUNCTION control.complete_scratch_erasure(uuid,jsonb,uuid[],bytea,bytea,bytea) FROM PUBLIC;

CREATE FUNCTION control.scratch_erasure_copy_clear(p_request uuid, p_typed jsonb)
RETURNS boolean LANGUAGE plpgsql SECURITY INVOKER SET search_path = pg_catalog
SET humaux.tenant_id = ''
AS $$
DECLARE
    v_tenant uuid;
    v_roots uuid[];
BEGIN
    IF NOT private.erasure_replay_scratch() OR jsonb_typeof(p_typed) IS DISTINCT FROM 'array' THEN
        RETURN false;
    END IF;
    FOR v_tenant IN SELECT tenant_id FROM control.tenants LOOP
        PERFORM set_config('humaux.tenant_id', v_tenant::text, true);
        IF EXISTS (
            SELECT FROM private.memory_records m WHERE m.tenant_id = v_tenant
              AND p_typed @> jsonb_build_array(jsonb_build_object('kind','MEMORY','sha256',
                    private.erasure_journal_v2_target_hash('MEMORY', m.memory_id)))
        ) THEN
            RETURN false;
        END IF;
        SELECT ARRAY(
            SELECT e.evidence_id FROM private.evidence_objects e WHERE e.tenant_id = v_tenant
              AND p_typed @> jsonb_build_array(jsonb_build_object('kind','EVIDENCE','sha256',
                    private.erasure_journal_v2_target_hash('EVIDENCE', e.evidence_id)))
        ) INTO v_roots;
        IF cardinality(v_roots) > 0 AND NOT EXISTS (
            SELECT FROM private.evidence_closure_pg_census(v_tenant, p_request, v_roots)
             WHERE payload_cleared AND NOT request_fingerprint_pending
        ) THEN
            RETURN false;
        END IF;
    END LOOP;
    RETURN true;
END;
$$;
ALTER FUNCTION control.scratch_erasure_copy_clear(uuid,jsonb) OWNER TO role_migration_owner;
REVOKE ALL ON FUNCTION control.scratch_erasure_copy_clear(uuid,jsonb) FROM PUBLIC;

CREATE TRIGGER require_erasure_complete_insert
BEFORE INSERT ON control.deletion_requests
FOR EACH ROW WHEN (NEW.scope_kind IN ('MEMORY','EVIDENCE_CLOSURE') AND NEW.state = 'COMPLETED')
EXECUTE FUNCTION private.require_erasure_complete_receipt();
