-- ADR-0067 D-B/D-J: FK cascades can reach anchors hidden from the caller's RLS view.
CREATE FUNCTION private.refuse_note_anchor_purge() RETURNS trigger
LANGUAGE plpgsql SECURITY INVOKER SET search_path = pg_catalog
AS $$
BEGIN
    IF pg_catalog.current_setting('humaux.preserve_note_anchors', true) = 'on' THEN
        IF current_user <> 'role_migration_owner' THEN
            RAISE EXCEPTION 'note anchor purge context requires the migration owner' USING ERRCODE = '42501';
        END IF;
        RAISE EXCEPTION 'retained note anchor' USING ERRCODE = '23503';
    END IF;
    RETURN OLD;
END;
$$;
ALTER FUNCTION private.refuse_note_anchor_purge() OWNER TO role_migration_owner;
REVOKE ALL ON FUNCTION private.refuse_note_anchor_purge() FROM PUBLIC;

CREATE TRIGGER preserve_note_identity_for_memory_purge
    BEFORE DELETE ON private.identity_note_materializations
    FOR EACH ROW EXECUTE FUNCTION private.refuse_note_anchor_purge();
CREATE TRIGGER preserve_note_head_for_memory_purge
    BEFORE DELETE ON private.note_heads
    FOR EACH ROW EXECUTE FUNCTION private.refuse_note_anchor_purge();

-- ADR-0092 D-C: the DB-only MEMORY authority step.
CREATE FUNCTION control.purge_deletion_request(p_request_id uuid) RETURNS text
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog
AS $$
DECLARE
    v_tenant uuid := NULLIF(pg_catalog.current_setting('humaux.tenant_id', true), '')::uuid;
    v_memory uuid;
    v_scope text;
    v_confirmed timestamptz;
    v_step text;
    v_prior_anchor_marker text;
    v_removed boolean;
BEGIN
    SELECT r.scope_id, r.scope_kind, r.logical_deleted_at
      INTO v_memory, v_scope, v_confirmed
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

    BEGIN
        v_prior_anchor_marker := pg_catalog.current_setting('humaux.preserve_note_anchors', true);
        SET LOCAL humaux.preserve_note_anchors = 'on';
        DELETE FROM private.memory_records m
         WHERE m.tenant_id = v_tenant AND m.memory_id = v_memory AND m.status = 'revoked';
        v_removed := FOUND;
        PERFORM pg_catalog.set_config('humaux.preserve_note_anchors', COALESCE(v_prior_anchor_marker, ''), true);
        IF NOT v_removed THEN
            RETURN 'TARGET_NOT_ELIGIBLE';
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

ALTER FUNCTION control.purge_deletion_request(uuid) OWNER TO role_migration_owner;
REVOKE ALL ON FUNCTION control.purge_deletion_request(uuid) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION control.purge_deletion_request(uuid) TO role_maintenance;

COMMENT ON FUNCTION control.purge_deletion_request(uuid) IS
    'ADR-0092 D-C: retained Evidence must keep its identity.';
