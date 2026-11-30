CREATE TABLE control.erasure_journal_v2_head (
    singleton boolean PRIMARY KEY CHECK (singleton),
    generation uuid NOT NULL,
    record_no bigint NOT NULL CHECK (record_no >= 0),
    record_sha256 bytea NOT NULL CHECK (octet_length(record_sha256) = 32)
);

CREATE TABLE control.erasure_journal_v2 (
    generation uuid NOT NULL,
    record_no bigint NOT NULL CHECK (record_no > 0),
    previous_sha256 bytea NOT NULL CHECK (octet_length(previous_sha256) = 32),
    record_sha256 bytea NOT NULL CHECK (octet_length(record_sha256) = 32),
    request_id uuid NOT NULL UNIQUE,
    scope_kind text NOT NULL CHECK (scope_kind IN ('MEMORY', 'EVIDENCE_CLOSURE')),
    confirmed_at_micros bigint NOT NULL,
    manifest_sha256 bytea NOT NULL CHECK (octet_length(manifest_sha256) = 32),
    typed_targets jsonb NOT NULL CHECK (jsonb_typeof(typed_targets) = 'array'),
    PRIMARY KEY (generation, record_no)
);

CREATE FUNCTION private.erasure_journal_v2_genesis(p_generation uuid)
RETURNS bytea LANGUAGE sql IMMUTABLE STRICT
SET search_path = pg_catalog
AS $$
    SELECT sha256(convert_to('humaux.erasure-journal.genesis.v2' || chr(10), 'UTF8') || uuid_send(p_generation));
$$;

CREATE FUNCTION private.erasure_journal_v2_target_hash(p_kind text, p_id uuid)
RETURNS text LANGUAGE sql IMMUTABLE STRICT
SET search_path = pg_catalog
AS $$
    SELECT encode(sha256(convert_to(p_kind, 'UTF8') || uuid_send(p_id)), 'hex');
$$;

CREATE FUNCTION private.erasure_journal_v2_record_hash(p_record control.erasure_journal_v2)
RETURNS bytea LANGUAGE sql IMMUTABLE STRICT
SET search_path = pg_catalog
AS $$
    SELECT sha256(
        convert_to('humaux.erasure-journal.record.v2' || chr(10), 'UTF8')
        || uuid_send(p_record.generation) || int8send(p_record.record_no) || p_record.previous_sha256
        || uuid_send(p_record.request_id) || convert_to(p_record.scope_kind, 'UTF8') || decode('00', 'hex')
        || int8send(p_record.confirmed_at_micros) || p_record.manifest_sha256
        || int8send(jsonb_array_length(p_record.typed_targets)::bigint)
        || (SELECT string_agg(convert_to(item->>'kind', 'UTF8') || decode('00', 'hex')
                              || decode(item->>'sha256', 'hex'), ''::bytea ORDER BY ordinal)
              FROM jsonb_array_elements(p_record.typed_targets) WITH ORDINALITY AS t(item, ordinal))
    );
$$;

INSERT INTO control.erasure_journal_v2_head (singleton, generation, record_no, record_sha256)
SELECT true, g.id, 0, private.erasure_journal_v2_genesis(g.id)
FROM (SELECT uuidv7() AS id) g;

ALTER TABLE control.erasure_journal_v2_head OWNER TO role_migration_owner;
ALTER TABLE control.erasure_journal_v2 OWNER TO role_migration_owner;
ALTER TABLE control.erasure_journal_v2_head ENABLE ROW LEVEL SECURITY;
ALTER TABLE control.erasure_journal_v2_head FORCE ROW LEVEL SECURITY;
ALTER TABLE control.erasure_journal_v2 ENABLE ROW LEVEL SECURITY;
ALTER TABLE control.erasure_journal_v2 FORCE ROW LEVEL SECURITY;
CREATE POLICY erasure_journal_v2_head_owner ON control.erasure_journal_v2_head
    TO role_migration_owner USING (true) WITH CHECK (true);
CREATE POLICY erasure_journal_v2_owner ON control.erasure_journal_v2
    TO role_migration_owner USING (true) WITH CHECK (true);
REVOKE ALL ON TABLE control.erasure_journal_v2_head, control.erasure_journal_v2
    FROM PUBLIC, role_gateway, role_maintenance, role_private_worker, role_consolidation_worker,
         role_public_worker, role_retrieval_worker, role_batch_issuer, role_admin, role_health_reader;

CREATE FUNCTION private.append_erasure_journal_v2()
RETURNS trigger LANGUAGE plpgsql SECURITY INVOKER
SET search_path = pg_catalog
AS $$
DECLARE
    v_head control.erasure_journal_v2_head%ROWTYPE;
    v_record control.erasure_journal_v2%ROWTYPE;
BEGIN
    IF current_user <> 'role_migration_owner' OR NEW.confirm_token_id IS NULL
       OR current_setting('fsync') <> 'on' THEN
        RAISE EXCEPTION 'erasure journal v2 cannot durably record confirmation' USING ERRCODE = '55000';
    END IF;

    SELECT sha256(convert_to('humaux.deletion.manifest.v1' || chr(10), 'UTF8')
                 || string_agg(convert_to(kind, 'UTF8') || decode('00', 'hex') || uuid_send(id),
                               ''::bytea ORDER BY kind COLLATE "C", id)),
           jsonb_agg(jsonb_build_object('kind', kind, 'sha256', target_hash)
                     ORDER BY kind COLLATE "C", target_hash COLLATE "C")
      INTO v_record.manifest_sha256, v_record.typed_targets
      FROM (
          SELECT kind, id, private.erasure_journal_v2_target_hash(kind, id) AS target_hash
          FROM control.deletion_targets
          WHERE tenant_id = NEW.tenant_id AND request_id = NEW.deletion_request_id
      ) AS frozen;
    IF v_record.manifest_sha256 IS DISTINCT FROM NEW.manifest_hash THEN
        RAISE EXCEPTION 'erasure journal v2 frozen manifest differs' USING ERRCODE = '40001';
    END IF;

    SELECT * INTO STRICT v_head FROM control.erasure_journal_v2_head WHERE singleton FOR UPDATE;
    v_record.generation := v_head.generation;
    v_record.record_no := v_head.record_no + 1;
    v_record.previous_sha256 := v_head.record_sha256;
    v_record.request_id := NEW.deletion_request_id;
    v_record.scope_kind := NEW.scope_kind;
    v_record.confirmed_at_micros := (extract(epoch FROM NEW.logical_deleted_at) * 1000000)::bigint;
    v_record.record_sha256 := private.erasure_journal_v2_record_hash(v_record);
    INSERT INTO control.erasure_journal_v2 SELECT (v_record).*;
    UPDATE control.erasure_journal_v2_head
       SET record_no = v_record.record_no, record_sha256 = v_record.record_sha256
     WHERE singleton;
    PERFORM set_config('synchronous_commit', 'on', true);
    RETURN NEW;
END;
$$;

CREATE FUNCTION private.verify_erasure_journal_v2(
    p_records jsonb, p_backup_generation uuid, p_backup_record_no bigint, p_backup_sha256 bytea,
    p_cutover_generation uuid, p_cutover_record_no bigint, p_cutover_sha256 bytea, p_confirmations uuid[]
) RETURNS boolean LANGUAGE plpgsql IMMUTABLE SECURITY INVOKER
SET search_path = pg_catalog
SET bytea_output = 'hex'
AS $$
DECLARE
    v_item jsonb;
    v_record control.erasure_journal_v2%ROWTYPE;
    v_prior bytea := private.erasure_journal_v2_genesis(p_backup_generation);
    v_record_no bigint := 0;
    v_requests uuid[] := ARRAY[]::uuid[];
    v_targets_valid boolean;
BEGIN
    IF jsonb_typeof(p_records) IS DISTINCT FROM 'array' OR p_backup_generation IS NULL
       OR p_cutover_generation IS DISTINCT FROM p_backup_generation
       OR p_backup_record_no IS NULL OR p_backup_record_no < 0
       OR octet_length(p_backup_sha256) IS DISTINCT FROM 32
       OR p_cutover_record_no IS NULL OR p_cutover_record_no < p_backup_record_no
       OR octet_length(p_cutover_sha256) IS DISTINCT FROM 32 OR p_confirmations IS NULL THEN
        RETURN false;
    END IF;
    IF jsonb_array_length(p_records) <> p_cutover_record_no
       OR cardinality(p_confirmations) <> p_cutover_record_no
       OR (p_backup_record_no = 0 AND p_backup_sha256 IS DISTINCT FROM v_prior) THEN
        RETURN false;
    END IF;

    FOR v_item IN SELECT value FROM jsonb_array_elements(p_records) LOOP
        v_record := jsonb_populate_record(NULL::control.erasure_journal_v2, v_item);
        v_record_no := v_record_no + 1;
        IF to_jsonb(v_record) IS DISTINCT FROM v_item
           OR v_record.generation IS DISTINCT FROM p_backup_generation
           OR v_record.record_no IS DISTINCT FROM v_record_no
           OR v_record.previous_sha256 IS DISTINCT FROM v_prior
           OR octet_length(v_record.record_sha256) IS DISTINCT FROM 32
           OR v_record.request_id IS NULL OR v_record.confirmed_at_micros IS NULL
           OR v_record.scope_kind IS NULL OR v_record.scope_kind NOT IN ('MEMORY', 'EVIDENCE_CLOSURE')
           OR octet_length(v_record.manifest_sha256) IS DISTINCT FROM 32
           OR jsonb_typeof(v_record.typed_targets) IS DISTINCT FROM 'array' THEN
            RETURN false;
        END IF;
        SELECT bool_and((
                   item = jsonb_build_object('kind', item->>'kind', 'sha256', item->>'sha256')
                   AND item->>'kind' IN ('MEMORY', 'EVIDENCE')
                   AND item->>'sha256' ~ '^[0-9a-f]{64}$'
               ) IS TRUE)
               AND count(*) = count(DISTINCT item)
               AND v_record.typed_targets = jsonb_agg(item ORDER BY
                   (item->>'kind') COLLATE "C", (item->>'sha256') COLLATE "C")
               AND CASE v_record.scope_kind
                     WHEN 'MEMORY' THEN count(*) = 1 AND count(*) FILTER (WHERE item->>'kind' = 'MEMORY') = 1
                     ELSE count(*) FILTER (WHERE item->>'kind' = 'EVIDENCE') > 0
                   END
          INTO v_targets_valid FROM jsonb_array_elements(v_record.typed_targets) AS t(item);

        IF v_targets_valid IS DISTINCT FROM true
           OR v_record.record_sha256 IS DISTINCT FROM private.erasure_journal_v2_record_hash(v_record)
           OR (v_record_no = p_backup_record_no AND v_record.record_sha256 IS DISTINCT FROM p_backup_sha256) THEN
            RETURN false;
        END IF;
        v_prior := v_record.record_sha256;
        v_requests := array_append(v_requests, v_record.request_id);
    END LOOP;

    RETURN v_prior = p_cutover_sha256
       AND cardinality(v_requests) = (SELECT count(DISTINCT id) FROM unnest(v_requests) AS ids(id))
       AND ARRAY(SELECT id FROM unnest(v_requests) AS ids(id) ORDER BY id)
         = ARRAY(SELECT id FROM unnest(p_confirmations) AS ids(id) ORDER BY id);
EXCEPTION WHEN data_exception THEN
    RETURN false;
END;
$$;

ALTER FUNCTION private.erasure_journal_v2_genesis(uuid) OWNER TO role_migration_owner;
ALTER FUNCTION private.erasure_journal_v2_target_hash(text, uuid) OWNER TO role_migration_owner;
ALTER FUNCTION private.erasure_journal_v2_record_hash(control.erasure_journal_v2) OWNER TO role_migration_owner;
ALTER FUNCTION private.append_erasure_journal_v2() OWNER TO role_migration_owner;
ALTER FUNCTION private.verify_erasure_journal_v2(jsonb, uuid, bigint, bytea, uuid, bigint, bytea, uuid[]) OWNER TO role_migration_owner;
REVOKE ALL ON FUNCTION private.erasure_journal_v2_genesis(uuid),
    private.erasure_journal_v2_target_hash(text, uuid),
    private.erasure_journal_v2_record_hash(control.erasure_journal_v2),
    private.append_erasure_journal_v2(),
    private.verify_erasure_journal_v2(jsonb, uuid, bigint, bytea, uuid, bigint, bytea, uuid[]) FROM PUBLIC;

CREATE TRIGGER deletion_confirmation_erasure_journal_v2
AFTER UPDATE OF logical_deleted_at ON control.deletion_requests
FOR EACH ROW WHEN (
    OLD.logical_deleted_at IS NULL AND NEW.logical_deleted_at IS NOT NULL
    AND NEW.scope_kind IN ('MEMORY', 'EVIDENCE_CLOSURE')
) EXECUTE FUNCTION private.append_erasure_journal_v2();
