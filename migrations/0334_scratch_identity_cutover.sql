CREATE TABLE control.dr_identity_head (
    singleton boolean PRIMARY KEY CHECK (singleton),
    generation uuid NOT NULL,
    record_no bigint NOT NULL CHECK (record_no >= 0),
    unreconciled_users uuid[] NOT NULL DEFAULT '{}'
);

CREATE TABLE control.dr_identity_journal (
    record_no bigint PRIMARY KEY CHECK (record_no > 0),
    relation_name text NOT NULL CHECK (relation_name IN
        ('user_emails', 'workspace_memberships', 'memberships', 'workspaces', 'users', 'tenants')),
    prior jsonb,
    current_row jsonb,
    CHECK (prior IS NOT NULL OR current_row IS NOT NULL)
);

INSERT INTO control.dr_identity_head (singleton, generation, record_no) VALUES (true, uuidv7(), 0);

ALTER TABLE control.dr_identity_head OWNER TO role_migration_owner;
ALTER TABLE control.dr_identity_journal OWNER TO role_migration_owner;
ALTER TABLE control.dr_identity_head ENABLE ROW LEVEL SECURITY;
ALTER TABLE control.dr_identity_head FORCE ROW LEVEL SECURITY;
ALTER TABLE control.dr_identity_journal ENABLE ROW LEVEL SECURITY;
ALTER TABLE control.dr_identity_journal FORCE ROW LEVEL SECURITY;
CREATE POLICY dr_identity_head_owner ON control.dr_identity_head TO role_migration_owner USING (true);
CREATE POLICY dr_identity_journal_owner ON control.dr_identity_journal TO role_migration_owner USING (true);
REVOKE ALL ON control.dr_identity_head, control.dr_identity_journal FROM PUBLIC,
    role_gateway, role_maintenance, role_private_worker, role_consolidation_worker,
    role_public_worker, role_retrieval_worker, role_batch_issuer, role_admin, role_health_reader;

CREATE FUNCTION control.scratch_identity_guard(p_source boolean)
RETURNS boolean LANGUAGE sql STABLE SET search_path = pg_catalog AS $$
    SELECT inet_server_addr() IS NULL
       AND current_setting('listen_addresses') = ''
       AND EXISTS (
           SELECT FROM pg_database d WHERE d.datname = current_database()
            AND CASE WHEN p_source THEN
                d.datname ~ '^humaux_thread_ci_[a-z0-9_]+$'
                AND shobj_description(d.oid, 'pg_database') = 'humaux-dr-01a-synthetic'
            ELSE
                d.datname = 'humaux_thread_ci_candidate'
                AND shobj_description(d.oid, 'pg_database') = 'humaux-dr-01b-scratch'
            END
       );
$$;

CREATE FUNCTION control.scratch_identity_append()
RETURNS trigger LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog AS $$
DECLARE
    revision bigint;
BEGIN
    IF NOT control.scratch_identity_guard(true) THEN
        IF current_database() ~ '^humaux_thread_ci_[a-z0-9_]+$' AND NOT control.scratch_identity_guard(false)
           AND EXISTS (SELECT FROM control.dr_identity_head WHERE singleton AND record_no > 0) THEN
            RAISE EXCEPTION 'active identity journal lost source attestation' USING ERRCODE = '55000';
        END IF;
        RETURN NULL;
    END IF;
    IF TG_OP = 'TRUNCATE' THEN
        RAISE EXCEPTION 'identity journal requires row-level changes' USING ERRCODE = '55000';
    END IF;
    IF current_setting('fsync') <> 'on' THEN
        RAISE EXCEPTION 'identity journal requires durable writes' USING ERRCODE = '55000';
    END IF;
    PERFORM set_config('synchronous_commit', 'on', true);
    UPDATE control.dr_identity_head SET record_no = record_no + 1 WHERE singleton RETURNING record_no INTO STRICT revision;
    INSERT INTO control.dr_identity_journal
    VALUES (revision, TG_TABLE_NAME, to_jsonb(OLD), to_jsonb(NEW));
    RETURN NULL;
END;
$$;

ALTER FUNCTION control.scratch_identity_append() SET timezone = 'UTC';

ALTER FUNCTION control.scratch_identity_guard(boolean) OWNER TO role_migration_owner;
ALTER FUNCTION control.scratch_identity_append() OWNER TO role_migration_owner;
REVOKE ALL ON FUNCTION control.scratch_identity_guard(boolean), control.scratch_identity_append() FROM PUBLIC;

DO $$
DECLARE
    relation_name text;
BEGIN
    FOREACH relation_name IN ARRAY ARRAY['user_emails','workspace_memberships','memberships','workspaces','users','tenants']
    LOOP
        EXECUTE format(
            'CREATE TRIGGER dr_identity_append AFTER INSERT OR UPDATE OR DELETE ON control.%I
             FOR EACH ROW WHEN (current_database() ~ ''^humaux_thread_ci_[a-z0-9_]+$'')
             EXECUTE FUNCTION control.scratch_identity_append()', relation_name);
        EXECUTE format(
            'CREATE TRIGGER dr_identity_truncate BEFORE TRUNCATE ON control.%I
             FOR EACH STATEMENT EXECUTE FUNCTION control.scratch_identity_append()', relation_name);
        EXECUTE format('ALTER TABLE control.%I ENABLE ALWAYS TRIGGER dr_identity_append', relation_name);
        EXECUTE format('ALTER TABLE control.%I ENABLE ALWAYS TRIGGER dr_identity_truncate', relation_name);
    END LOOP;
END;
$$;

CREATE FUNCTION control.scratch_identity_checkpoint()
RETURNS TABLE (generation uuid, record_no bigint)
LANGUAGE plpgsql SECURITY INVOKER SET search_path = pg_catalog AS $$
BEGIN
    IF NOT control.scratch_identity_guard(true) OR current_user <> 'postgres' THEN
        RAISE EXCEPTION 'identity journal requires an isolated synthetic source' USING ERRCODE = '42501';
    END IF;
    IF (SELECT count(*) FROM pg_trigger
        WHERE tgrelid IN ('control.user_emails'::regclass, 'control.workspace_memberships'::regclass,
                          'control.memberships'::regclass, 'control.workspaces'::regclass,
                          'control.users'::regclass, 'control.tenants'::regclass)
          AND tgname IN ('dr_identity_append', 'dr_identity_truncate')
          AND tgfoid = 'control.scratch_identity_append()'::regprocedure
          AND tgenabled = 'A') <> 12 THEN
        RAISE EXCEPTION 'identity journal capture is unavailable' USING ERRCODE = '55000';
    END IF;
    RETURN QUERY SELECT h.generation, h.record_no FROM control.dr_identity_head h WHERE h.singleton;
END;
$$;

CREATE FUNCTION control.scratch_identity_cutover(p_generation uuid, p_snapshot bigint)
RETURNS jsonb
LANGUAGE plpgsql SECURITY INVOKER SET search_path = pg_catalog SET timezone = 'UTC' AS $$
DECLARE
    v_head record;
BEGIN
    LOCK TABLE control.user_emails, control.workspace_memberships, control.memberships,
               control.workspaces, control.users, control.tenants IN SHARE MODE NOWAIT;
    SELECT c.generation, c.record_no INTO STRICT v_head
    FROM control.scratch_identity_checkpoint() c;
    IF p_generation IS DISTINCT FROM v_head.generation
       OR p_snapshot IS NULL OR p_snapshot NOT BETWEEN 0 AND v_head.record_no
       OR (SELECT count(*) FROM control.dr_identity_journal
           WHERE record_no <= v_head.record_no) <> v_head.record_no
       OR EXISTS (SELECT FROM control.dr_identity_journal WHERE record_no > v_head.record_no) THEN
        RAISE EXCEPTION 'identity journal coverage is incomplete' USING ERRCODE = '55000';
    END IF;

    RETURN (
        WITH latest_mail AS (
            SELECT DISTINCT ON (email_id) email_id, j.current_row
            FROM control.dr_identity_journal j
            CROSS JOIN LATERAL (SELECT COALESCE(j.current_row, j.prior)->>'user_email_id' AS email_id) k
            WHERE j.relation_name = 'user_emails'
            ORDER BY email_id, j.record_no DESC
        ), latest_workspace AS (
            SELECT DISTINCT ON (tenant_id, workspace_id, user_id) tenant_id, workspace_id, user_id, j.current_row
            FROM control.dr_identity_journal j
            CROSS JOIN LATERAL jsonb_to_record(COALESCE(j.current_row, j.prior))
                AS k(tenant_id uuid, workspace_id uuid, user_id uuid)
            WHERE j.relation_name = 'workspace_memberships'
            ORDER BY tenant_id, workspace_id, user_id, j.record_no DESC
        ), covered_users AS (
            SELECT u.user_id
            FROM control.users u
            WHERE u.state = 'ACTIVE'
              AND NOT EXISTS (
                  SELECT FROM control.dr_identity_journal j
                  WHERE j.record_no > p_snapshot AND j.relation_name = 'users'
                    AND j.prior->>'user_id' = u.user_id::text
                    AND j.prior IS DISTINCT FROM j.current_row
              )
              AND NOT EXISTS (
                  SELECT FROM control.user_emails e
                  LEFT JOIN latest_mail l ON l.email_id = e.user_email_id::text
                  WHERE e.user_id = u.user_id AND l.current_row IS DISTINCT FROM to_jsonb(e)
              )
              AND NOT EXISTS (
                  SELECT FROM control.workspace_memberships w
                  LEFT JOIN latest_workspace l USING (tenant_id, workspace_id, user_id)
                  WHERE w.user_id = u.user_id AND w.state = 'ACTIVE'
                    AND l.current_row IS DISTINCT FROM to_jsonb(w)
              )
        ), mailboxes AS (
            SELECT e.* FROM control.user_emails e
            JOIN covered_users u USING (user_id)
            WHERE e.verified_at IS NOT NULL
        ), touched AS (
            SELECT relation_name, prior, current_row
            FROM control.dr_identity_journal
            WHERE record_no > p_snapshot AND prior IS NOT NULL AND prior IS DISTINCT FROM current_row
        ), grants AS (
            SELECT w.tenant_id, w.workspace_id, w.user_id, w.role
            FROM control.workspace_memberships w
            JOIN covered_users u USING (user_id)
            JOIN control.memberships m USING (tenant_id, user_id)
            JOIN control.tenants t USING (tenant_id)
            WHERE w.state = 'ACTIVE' AND m.state = 'ACTIVE' AND t.state = 'ACTIVE'
              AND NOT EXISTS (
                  SELECT FROM touched j WHERE
                    (j.relation_name IN ('workspace_memberships', 'memberships')
                     AND j.prior->>'tenant_id' = w.tenant_id::text
                     AND j.prior->>'user_id' = w.user_id::text
                     AND (j.relation_name = 'memberships' OR j.prior->>'workspace_id' = w.workspace_id::text))
                 OR (j.relation_name = 'users' AND j.prior->>'user_id' = w.user_id::text)
                 OR (j.relation_name = 'tenants' AND j.prior->>'tenant_id' = w.tenant_id::text
                     AND (j.prior->>'state', j.prior->>'security_epoch') IS DISTINCT FROM
                         (j.current_row->>'state', j.current_row->>'security_epoch'))
                 OR (j.relation_name = 'workspaces' AND j.prior->>'workspace_id' = w.workspace_id::text)
              )
        )
        SELECT jsonb_build_object(
            'generation', v_head.generation, 'record_no', v_head.record_no,
            'covered_users', COALESCE((SELECT jsonb_agg(u.user_id) FROM covered_users u), '[]'::jsonb),
            'mailboxes', COALESCE((SELECT jsonb_agg(m) FROM mailboxes m), '[]'::jsonb),
            'grants', COALESCE((SELECT jsonb_agg(g) FROM grants g), '[]'::jsonb))
    );
END;
$$;

CREATE FUNCTION control.scratch_apply_identity(p_evidence jsonb)
RETURNS void LANGUAGE plpgsql SECURITY INVOKER SET search_path = pg_catalog AS $$
BEGIN
    IF NOT control.scratch_identity_guard(false) OR current_user <> 'postgres' THEN
        RAISE EXCEPTION 'identity reconciliation requires an isolated scratch target' USING ERRCODE = '42501';
    END IF;
    LOCK TABLE control.user_emails, control.workspace_memberships, control.email_challenges,
               control.sessions IN SHARE ROW EXCLUSIVE MODE;
    IF jsonb_typeof(p_evidence->'mailboxes') IS DISTINCT FROM 'array'
       OR jsonb_typeof(p_evidence->'grants') IS DISTINCT FROM 'array'
       OR jsonb_typeof(p_evidence->'covered_users') IS DISTINCT FROM 'array'
       OR EXISTS (SELECT FROM control.email_challenges) OR EXISTS (SELECT FROM control.sessions) THEN
        RAISE EXCEPTION 'scratch identity reconciliation requires evidence before login' USING ERRCODE = '55000';
    END IF;

    INSERT INTO control.dr_identity_head (singleton, generation, record_no, unreconciled_users)
    SELECT true, (p_evidence->>'generation')::uuid, (p_evidence->>'record_no')::bigint,
        ARRAY(SELECT user_id FROM control.users
              WHERE state = 'ACTIVE' AND NOT (p_evidence->'covered_users' ? user_id::text)
              ORDER BY user_id)
    ON CONFLICT (singleton) DO UPDATE SET (generation, record_no, unreconciled_users) =
        (EXCLUDED.generation, EXCLUDED.record_no, EXCLUDED.unreconciled_users);

    DELETE FROM control.user_emails;
    INSERT INTO control.user_emails (user_email_id, user_id, original_email, canonical_email, is_primary, verified_at, created_at)
    SELECT e.user_email_id, e.user_id, e.original_email, e.canonical_email, e.is_primary, e.verified_at, e.created_at
    FROM jsonb_populate_recordset(NULL::control.user_emails, p_evidence->'mailboxes') e
    JOIN control.users u USING (user_id)
    WHERE u.state = 'ACTIVE' AND e.verified_at IS NOT NULL
      AND p_evidence->'covered_users' ? u.user_id::text;

    UPDATE control.workspace_memberships w SET state = 'REMOVED'
    WHERE w.state = 'ACTIVE' AND NOT EXISTS (
        SELECT FROM jsonb_to_recordset(p_evidence->'grants') a(tenant_id uuid, workspace_id uuid, user_id uuid, role text)
        WHERE (a.tenant_id, a.workspace_id, a.user_id, a.role) = (w.tenant_id, w.workspace_id, w.user_id, w.role)
          AND p_evidence->'covered_users' ? w.user_id::text
    );
END;
$$;

ALTER FUNCTION control.scratch_identity_checkpoint() OWNER TO role_migration_owner;
ALTER FUNCTION control.scratch_identity_cutover(uuid, bigint) OWNER TO role_migration_owner;
ALTER FUNCTION control.scratch_apply_identity(jsonb) OWNER TO role_migration_owner;
REVOKE ALL ON FUNCTION control.scratch_identity_checkpoint(), control.scratch_identity_cutover(uuid, bigint),
    control.scratch_apply_identity(jsonb) FROM PUBLIC;
