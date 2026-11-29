CREATE TABLE control.erasure_ledger (
    request_id uuid PRIMARY KEY,
    scope_kind text NOT NULL CHECK (scope_kind IN ('MEMORY', 'EVIDENCE_CLOSURE', 'SUBJECT', 'DOCUMENT', 'TENANT')),
    target_sha256 text[] NOT NULL CHECK (cardinality(target_sha256) > 0),
    confirmed_at timestamptz NOT NULL,
    recorded_at timestamptz NOT NULL DEFAULT clock_timestamp()
);

ALTER TABLE control.erasure_ledger OWNER TO role_migration_owner;
ALTER TABLE control.erasure_ledger ENABLE ROW LEVEL SECURITY;
ALTER TABLE control.erasure_ledger FORCE ROW LEVEL SECURITY;
CREATE POLICY erasure_ledger_owner ON control.erasure_ledger
    TO role_migration_owner USING (true) WITH CHECK (true);
REVOKE ALL ON control.erasure_ledger FROM PUBLIC, role_gateway, role_maintenance,
    role_private_worker, role_consolidation_worker, role_public_worker, role_retrieval_worker,
    role_batch_issuer, role_admin, role_health_reader;

CREATE FUNCTION control.erasure_journal_record(
    p_request uuid, p_scope text, p_targets text[], p_confirmed timestamptz
) RETURNS boolean
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog
AS $$
DECLARE
    v_tenant uuid := NULLIF(current_setting('humaux.tenant_id', true), '')::uuid;
    v_targets text[];
BEGIN
    IF v_tenant IS NULL OR NOT EXISTS (
        SELECT 1 FROM control.deletion_requests r
        WHERE r.tenant_id = v_tenant AND r.deletion_request_id = p_request
          AND r.scope_kind = p_scope AND r.logical_deleted_at = p_confirmed
    ) THEN
        RAISE EXCEPTION 'erasure journal: request identity mismatch' USING ERRCODE = '22023';
    END IF;
    SELECT array_agg(DISTINCT digest ORDER BY digest) INTO v_targets
    FROM (
        SELECT encode(sha256(uuid_send(t.id)), 'hex') AS digest
        FROM control.deletion_targets t
        WHERE t.tenant_id = v_tenant AND t.request_id = p_request
    ) hashes;
    IF v_targets IS NULL OR v_targets IS DISTINCT FROM p_targets THEN
        RAISE EXCEPTION 'erasure journal: target set mismatch' USING ERRCODE = '22023';
    END IF;
    INSERT INTO control.erasure_ledger (request_id, scope_kind, target_sha256, confirmed_at)
    VALUES (p_request, p_scope, p_targets, p_confirmed)
    ON CONFLICT (request_id) DO NOTHING;
    IF NOT EXISTS (
        SELECT 1 FROM control.erasure_ledger l WHERE l.request_id = p_request
          AND l.scope_kind = p_scope AND l.target_sha256 = p_targets AND l.confirmed_at = p_confirmed
    ) THEN
        RAISE EXCEPTION 'erasure journal: receipt conflict' USING ERRCODE = '22023';
    END IF;
    RETURN true;
END;
$$;
ALTER FUNCTION control.erasure_journal_record(uuid, text, text[], timestamptz) OWNER TO role_migration_owner;
REVOKE ALL ON FUNCTION control.erasure_journal_record(uuid, text, text[], timestamptz) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION control.erasure_journal_record(uuid, text, text[], timestamptz) TO role_maintenance;

CREATE FUNCTION control.erasure_journal_pending(p_limit integer)
RETURNS TABLE (request_id uuid, scope_kind text, target_sha256 text[], confirmed_at timestamptz)
LANGUAGE sql STABLE SECURITY DEFINER SET search_path = pg_catalog
AS $$
    SELECT r.deletion_request_id, r.scope_kind,
        ARRAY(SELECT DISTINCT encode(sha256(uuid_send(t.id)), 'hex')
              FROM control.deletion_targets t
              WHERE t.request_id = r.deletion_request_id AND t.tenant_id = r.tenant_id
              ORDER BY 1),
        r.logical_deleted_at
      FROM control.deletion_requests r
     WHERE r.tenant_id = NULLIF(current_setting('humaux.tenant_id', true), '')::uuid
       AND r.logical_deleted_at IS NOT NULL
       AND NOT EXISTS (SELECT 1 FROM control.erasure_ledger l WHERE l.request_id = r.deletion_request_id)
     ORDER BY r.logical_deleted_at, r.deletion_request_id
     LIMIT greatest(0, least(p_limit, 1000));
$$;
ALTER FUNCTION control.erasure_journal_pending(integer) OWNER TO role_migration_owner;
REVOKE ALL ON FUNCTION control.erasure_journal_pending(integer) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION control.erasure_journal_pending(integer) TO role_maintenance;

CREATE FUNCTION control.erasure_journal_covers(p_records jsonb) RETURNS boolean
LANGUAGE sql STABLE SECURITY DEFINER SET search_path = pg_catalog
AS $$
    SELECT p_records IS NOT NULL
       AND NOT EXISTS (
        SELECT 1
          FROM control.erasure_ledger l
         WHERE NOT EXISTS (
            SELECT 1
              FROM pg_catalog.jsonb_to_recordset(p_records)
                   AS j(request_id uuid, scope_kind text, target_sha256 text[], confirmed_at bigint)
             WHERE j.request_id = l.request_id AND j.scope_kind = l.scope_kind
               AND j.target_sha256 = l.target_sha256
               AND j.confirmed_at = EXTRACT(epoch FROM l.confirmed_at) * 1000000
         )
    );
$$;
ALTER FUNCTION control.erasure_journal_covers(jsonb) OWNER TO role_migration_owner;
REVOKE ALL ON FUNCTION control.erasure_journal_covers(jsonb) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION control.erasure_journal_covers(jsonb) TO role_maintenance;
