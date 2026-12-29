-- ADR-0145 D5–D7 / C-M28-5 (card M28-A2a): bi-temporal relation versions, the
-- shared predicate dictionary, tenant assertion contexts, evidence dependency
-- children, and append-only conflict events. Existing 0249 writers keep working
-- because the insert guard fills the new columns and closes the predecessor.

CREATE EXTENSION IF NOT EXISTS btree_gist;

CREATE TABLE private.relation_predicates (
  relation_kind text PRIMARY KEY,
  single_valued boolean NOT NULL,
  time_mode text NOT NULL,
  CONSTRAINT relation_predicates_time_mode_check
    CHECK (time_mode IN ('TEMPORAL', 'UNKNOWN_ALLOWED', 'ATEMPORAL')),
  CONSTRAINT relation_predicates_single_valued_temporal
    CHECK (NOT single_valued OR time_mode = 'TEMPORAL'),
  CONSTRAINT relation_predicates_kind_shape_key
    UNIQUE (relation_kind, single_valued, time_mode)
);

INSERT INTO private.relation_predicates (relation_kind, single_valued, time_mode) VALUES
  ('CONTAINS', false, 'TEMPORAL'),
  ('REFERENCES', false, 'TEMPORAL'),
  ('TARGETS', false, 'TEMPORAL'),
  ('SERVES', false, 'TEMPORAL'),
  ('OWNED_BY', true, 'TEMPORAL'),
  ('PART_OF', false, 'TEMPORAL');

CREATE TABLE private.assertion_contexts (
  context_id uuid PRIMARY KEY DEFAULT uuidv7(),
  tenant_id uuid NOT NULL,
  context_kind text NOT NULL,
  scope_id uuid,
  created_at timestamptz NOT NULL DEFAULT now(),
  CONSTRAINT assertion_contexts_kind_check
    CHECK (context_kind IN ('TENANT_GLOBAL', 'WORKSPACE', 'PROJECT')),
  CONSTRAINT assertion_contexts_scope_shape
    CHECK ((context_kind = 'TENANT_GLOBAL') = (scope_id IS NULL)),
  CONSTRAINT assertion_contexts_tenant_context_key UNIQUE (tenant_id, context_id)
);

CREATE UNIQUE INDEX assertion_contexts_one_tenant_global
  ON private.assertion_contexts (tenant_id)
  WHERE context_kind = 'TENANT_GLOBAL';

INSERT INTO private.assertion_contexts (tenant_id, context_kind, scope_id)
SELECT t.tenant_id, 'TENANT_GLOBAL', NULL
  FROM control.tenants t;

CREATE FUNCTION private.reject_bitemporal_mutation() RETURNS trigger
LANGUAGE plpgsql SET search_path = pg_catalog
AS $$
BEGIN
  RAISE EXCEPTION '% is immutable', TG_TABLE_NAME USING ERRCODE = '23514';
END;
$$;

CREATE TRIGGER relation_predicates_immutable
  BEFORE UPDATE OR DELETE ON private.relation_predicates
  FOR EACH ROW EXECUTE FUNCTION private.reject_bitemporal_mutation();
CREATE TRIGGER relation_predicates_immutable_truncate
  BEFORE TRUNCATE ON private.relation_predicates
  FOR EACH STATEMENT EXECUTE FUNCTION private.reject_bitemporal_mutation();

CREATE TRIGGER assertion_contexts_immutable
  BEFORE UPDATE OR DELETE ON private.assertion_contexts
  FOR EACH ROW EXECUTE FUNCTION private.reject_bitemporal_mutation();
CREATE TRIGGER assertion_contexts_immutable_truncate
  BEFORE TRUNCATE ON private.assertion_contexts
  FOR EACH STATEMENT EXECUTE FUNCTION private.reject_bitemporal_mutation();

ALTER TABLE private.relation_predicates OWNER TO role_migration_owner;
ALTER TABLE private.assertion_contexts OWNER TO role_migration_owner;
ALTER FUNCTION private.reject_bitemporal_mutation() OWNER TO role_migration_owner;
REVOKE ALL ON FUNCTION private.reject_bitemporal_mutation() FROM PUBLIC;

REVOKE ALL ON private.relation_predicates
  FROM PUBLIC, role_gateway, role_private_worker, role_consolidation_worker, role_public_worker,
       role_retrieval_worker, role_batch_issuer, role_maintenance, role_admin;
GRANT SELECT ON private.relation_predicates
  TO role_gateway, role_private_worker, role_consolidation_worker, role_retrieval_worker, role_maintenance;

ALTER TABLE private.assertion_contexts ENABLE ROW LEVEL SECURITY;
ALTER TABLE private.assertion_contexts FORCE ROW LEVEL SECURITY;
CREATE POLICY tenant_isolation ON private.assertion_contexts
  USING (tenant_id = NULLIF(current_setting('humaux.tenant_id', true), '')::uuid)
  WITH CHECK (tenant_id = NULLIF(current_setting('humaux.tenant_id', true), '')::uuid);
REVOKE ALL ON private.assertion_contexts
  FROM PUBLIC, role_gateway, role_private_worker, role_consolidation_worker, role_public_worker,
       role_retrieval_worker, role_batch_issuer, role_maintenance, role_admin;
GRANT SELECT, INSERT ON private.assertion_contexts TO role_gateway;
GRANT SELECT ON private.assertion_contexts
  TO role_private_worker, role_consolidation_worker, role_retrieval_worker, role_maintenance;

-- Drop the append-only triggers so the backfill can write the new columns.
DROP TRIGGER project_task_relations_append_only ON private.project_task_relations;
DROP TRIGGER project_subject_relations_append_only ON private.project_subject_relations;
DROP TRIGGER subject_relations_append_only ON private.subject_relations;

DO $extend$
DECLARE
  t text;
BEGIN
  FOREACH t IN ARRAY ARRAY['project_task_relations', 'project_subject_relations', 'subject_relations'] LOOP
    EXECUTE format('ALTER TABLE private.%I ADD COLUMN known_to timestamptz', t);
    EXECUTE format('ALTER TABLE private.%I ADD COLUMN context_id uuid', t);
    EXECUTE format('ALTER TABLE private.%I ADD COLUMN single_valued boolean', t);
    EXECUTE format('ALTER TABLE private.%I ADD COLUMN time_mode text', t);
    EXECUTE format(
      'ALTER TABLE private.%I ADD COLUMN dependency_count integer NOT NULL DEFAULT 0',
      t
    );
  END LOOP;
END
$extend$;

UPDATE private.project_task_relations r
   SET context_id = c.context_id,
       single_valued = p.single_valued,
       time_mode = p.time_mode,
       dependency_count = cardinality(r.factual_evidence_ids)
  FROM private.assertion_contexts c, private.relation_predicates p
 WHERE c.tenant_id = r.tenant_id
   AND c.context_kind = 'TENANT_GLOBAL'
   AND p.relation_kind = r.relation_kind;

UPDATE private.project_subject_relations r
   SET context_id = c.context_id,
       single_valued = p.single_valued,
       time_mode = p.time_mode,
       dependency_count = cardinality(r.factual_evidence_ids)
  FROM private.assertion_contexts c, private.relation_predicates p
 WHERE c.tenant_id = r.tenant_id
   AND c.context_kind = 'TENANT_GLOBAL'
   AND p.relation_kind = r.relation_kind;

UPDATE private.subject_relations r
   SET context_id = c.context_id,
       single_valued = p.single_valued,
       time_mode = p.time_mode,
       dependency_count = cardinality(r.factual_evidence_ids)
  FROM private.assertion_contexts c, private.relation_predicates p
 WHERE c.tenant_id = r.tenant_id
   AND c.context_kind = 'TENANT_GLOBAL'
   AND p.relation_kind = r.relation_kind;

-- Close every historical revision at the next revision's recorded_at so known_during
-- ranges of one relation_id do not overlap.
UPDATE private.project_task_relations cur
   SET known_to = nxt.recorded_at
  FROM private.project_task_relations nxt
 WHERE nxt.tenant_id = cur.tenant_id
   AND nxt.relation_id = cur.relation_id
   AND nxt.revision = cur.revision + 1
   AND cur.known_to IS NULL;

UPDATE private.project_subject_relations cur
   SET known_to = nxt.recorded_at
  FROM private.project_subject_relations nxt
 WHERE nxt.tenant_id = cur.tenant_id
   AND nxt.relation_id = cur.relation_id
   AND nxt.revision = cur.revision + 1
   AND cur.known_to IS NULL;

UPDATE private.subject_relations cur
   SET known_to = nxt.recorded_at
  FROM private.subject_relations nxt
 WHERE nxt.tenant_id = cur.tenant_id
   AND nxt.relation_id = cur.relation_id
   AND nxt.revision = cur.revision + 1
   AND cur.known_to IS NULL;

DO $constrain$
DECLARE
  t text;
BEGIN
  FOREACH t IN ARRAY ARRAY['project_task_relations', 'project_subject_relations', 'subject_relations'] LOOP
    EXECUTE format('ALTER TABLE private.%I ALTER COLUMN context_id SET NOT NULL', t);
    EXECUTE format('ALTER TABLE private.%I ALTER COLUMN single_valued SET NOT NULL', t);
    EXECUTE format('ALTER TABLE private.%I ALTER COLUMN time_mode SET NOT NULL', t);
    EXECUTE format('ALTER TABLE private.%I ALTER COLUMN valid DROP NOT NULL', t);
    EXECUTE format(
      'ALTER TABLE private.%I ADD COLUMN known_during tstzrange GENERATED ALWAYS AS (tstzrange(recorded_at, known_to, ''[)'')) STORED',
      t
    );
    EXECUTE format(
      'ALTER TABLE private.%I ADD CONSTRAINT %I CHECK (known_to IS NULL OR known_to >= recorded_at)',
      t, t || '_known_to_close_once'
    );
    EXECUTE format(
      'ALTER TABLE private.%I ADD CONSTRAINT %I CHECK (dependency_count >= 0)',
      t, t || '_dependency_count_nonnegative'
    );
    EXECUTE format(
      'ALTER TABLE private.%I ADD CONSTRAINT %I CHECK (valid IS NOT NULL OR time_mode = ''UNKNOWN_ALLOWED'')',
      t, t || '_valid_required_unless_unknown'
    );
    EXECUTE format(
      'ALTER TABLE private.%I ADD CONSTRAINT %I FOREIGN KEY (tenant_id, context_id) REFERENCES private.assertion_contexts (tenant_id, context_id)',
      t, t || '_context_fkey'
    );
    EXECUTE format(
      'ALTER TABLE private.%I ADD CONSTRAINT %I FOREIGN KEY (relation_kind, single_valued, time_mode) REFERENCES private.relation_predicates (relation_kind, single_valued, time_mode)',
      t, t || '_predicate_fkey'
    );
    EXECUTE format(
      'ALTER TABLE private.%I ADD CONSTRAINT %I EXCLUDE USING gist (tenant_id WITH =, relation_id WITH =, known_during WITH &&)',
      t, t || '_known_during_excl'
    );
  END LOOP;
END
$constrain$;

DO $owned$
BEGIN
  IF EXISTS (
    SELECT 1
      FROM private.subject_relations a
      JOIN private.subject_relations b
        ON a.tenant_id = b.tenant_id
       AND a.src_id = b.src_id
       AND a.relation_kind = 'OWNED_BY'
       AND b.relation_kind = 'OWNED_BY'
       AND a.context_id = b.context_id
       AND (a.relation_id, a.revision) < (b.relation_id, b.revision)
       AND a.single_valued
       AND b.single_valued
       AND a.valid IS NOT NULL AND b.valid IS NOT NULL
       AND NOT isempty(a.valid) AND NOT isempty(b.valid)
       AND a.known_during && b.known_during
       AND a.valid && b.valid
  ) THEN
    RAISE EXCEPTION '0372: existing OWNED_BY revisions overlap on valid and known time'
      USING ERRCODE = '23514';
  END IF;
END
$owned$;

ALTER TABLE private.subject_relations
  ADD CONSTRAINT subject_relations_owned_by_excl
  EXCLUDE USING gist (
    tenant_id WITH =,
    src_id WITH =,
    relation_kind WITH =,
    context_id WITH =,
    known_during WITH &&,
    valid WITH &&
  ) WHERE (single_valued AND valid IS NOT NULL AND NOT isempty(valid));

CREATE OR REPLACE FUNCTION private.reject_relation_revision_change() RETURNS trigger
LANGUAGE plpgsql SET search_path = pg_catalog
AS $$
BEGIN
  IF TG_OP = 'DELETE' THEN
    RAISE EXCEPTION '%: relation revisions are append-only; append a new revision instead', TG_TABLE_NAME
      USING ERRCODE = '23514';
  END IF;
  IF OLD.known_to IS NULL
     AND NEW.known_to IS NOT NULL
     AND NEW.known_to >= OLD.recorded_at
     AND NEW.tenant_id IS NOT DISTINCT FROM OLD.tenant_id
     AND NEW.relation_id IS NOT DISTINCT FROM OLD.relation_id
     AND NEW.revision IS NOT DISTINCT FROM OLD.revision
     AND NEW.src_id IS NOT DISTINCT FROM OLD.src_id
     AND NEW.dst_id IS NOT DISTINCT FROM OLD.dst_id
     AND NEW.relation_kind IS NOT DISTINCT FROM OLD.relation_kind
     AND NEW.valid IS NOT DISTINCT FROM OLD.valid
     AND NEW.decided_by IS NOT DISTINCT FROM OLD.decided_by
     AND NEW.proposed_by IS NOT DISTINCT FROM OLD.proposed_by
     AND NEW.factual_evidence_ids IS NOT DISTINCT FROM OLD.factual_evidence_ids
     AND NEW.authorization_evidence_id IS NOT DISTINCT FROM OLD.authorization_evidence_id
     AND NEW.recorded_at IS NOT DISTINCT FROM OLD.recorded_at
     AND NEW.context_id IS NOT DISTINCT FROM OLD.context_id
     AND NEW.single_valued IS NOT DISTINCT FROM OLD.single_valued
     AND NEW.time_mode IS NOT DISTINCT FROM OLD.time_mode
     AND NEW.dependency_count IS NOT DISTINCT FROM OLD.dependency_count THEN
    RETURN NEW;
  END IF;
  RAISE EXCEPTION '%: relation revisions are append-only except one known_to close', TG_TABLE_NAME
    USING ERRCODE = '23514';
END;
$$;

CREATE OR REPLACE FUNCTION private.relation_revision_guard() RETURNS trigger
LANGUAGE plpgsql SET search_path = pg_catalog, private
AS $$
DECLARE
  v_src_kind text := TG_ARGV[0];
  v_dst_kind text := TG_ARGV[1];
  v_prev_src uuid;
  v_prev_dst uuid;
  v_prev_kind text;
  v_rows bigint;
  v_principal uuid;
  v_cut timestamptz;
  v_pred_recorded timestamptz;
  v_single boolean;
  v_mode text;
BEGIN
  IF NEW.tenant_id IS NULL THEN RAISE EXCEPTION '%: no tenant context', TG_TABLE_NAME USING ERRCODE = '42501'; END IF;
  IF (SELECT count(*) FROM private.evidence_objects e
       WHERE e.tenant_id = NEW.tenant_id AND e.evidence_id = ANY (NEW.factual_evidence_ids))
     <> cardinality(NEW.factual_evidence_ids) THEN
    RAISE EXCEPTION '%: factual evidence must be distinct Evidence visible in this tenant', TG_TABLE_NAME
      USING ERRCODE = '23503';
  END IF;
  IF NEW.decided_by LIKE 'principal:%' THEN
    IF pg_input_is_valid(substr(NEW.decided_by, 11), 'uuid') THEN
      v_principal := substr(NEW.decided_by, 11)::uuid;
    END IF;
    IF NOT private.relation_principal_is_member(NEW.tenant_id, v_principal) THEN
      RAISE EXCEPTION '%: decided_by is not a live member of this tenant', TG_TABLE_NAME USING ERRCODE = '23503';
    END IF;
  END IF;
  IF TG_ARGV[0] = 'SUBJECT' THEN
    SELECT s.kind INTO v_src_kind FROM private.subjects s
     WHERE s.tenant_id = NEW.tenant_id AND s.subject_id = NEW.src_id;
  END IF;
  IF TG_ARGV[1] = 'SUBJECT' THEN
    SELECT s.kind INTO v_dst_kind FROM private.subjects s
     WHERE s.tenant_id = NEW.tenant_id AND s.subject_id = NEW.dst_id;
  END IF;
  IF v_src_kind IS NULL OR v_dst_kind IS NULL THEN
    RAISE EXCEPTION '%: relation endpoint not found', TG_TABLE_NAME USING ERRCODE = '23503';
  END IF;
  IF NOT private.relation_triple_allowed(v_src_kind, NEW.relation_kind, v_dst_kind) THEN
    RAISE EXCEPTION '%: (%, %, %) is not a whitelisted relation triple',
      TG_TABLE_NAME, v_src_kind, NEW.relation_kind, v_dst_kind
      USING ERRCODE = '23514', CONSTRAINT = 'relation_whitelist';
  END IF;
  IF NEW.revision > 1 THEN
    EXECUTE format('SELECT src_id, dst_id, relation_kind FROM %I.%I '
                   'WHERE tenant_id = $1 AND relation_id = $2 AND revision = $3',
                   TG_TABLE_SCHEMA, TG_TABLE_NAME)
       INTO v_prev_src, v_prev_dst, v_prev_kind
      USING NEW.tenant_id, NEW.relation_id, NEW.revision - 1;
    GET DIAGNOSTICS v_rows = ROW_COUNT;
    IF v_rows = 0 THEN
      RAISE EXCEPTION '%: revision % of relation % has no predecessor', TG_TABLE_NAME, NEW.revision, NEW.relation_id
        USING ERRCODE = '23514', CONSTRAINT = 'relation_revision_contiguous';
    END IF;
    IF (v_prev_src, v_prev_dst, v_prev_kind) IS DISTINCT FROM (NEW.src_id, NEW.dst_id, NEW.relation_kind) THEN
      RAISE EXCEPTION '%: a revision may not change the edge of relation %', TG_TABLE_NAME, NEW.relation_id
        USING ERRCODE = '23514', CONSTRAINT = 'relation_edge_immutable';
    END IF;
  END IF;

  IF NEW.recorded_at IS NULL THEN
    NEW.recorded_at := clock_timestamp();
  END IF;
  IF NEW.context_id IS NULL THEN
    SELECT c.context_id INTO NEW.context_id
      FROM private.assertion_contexts c
     WHERE c.tenant_id = NEW.tenant_id AND c.context_kind = 'TENANT_GLOBAL';
    IF NEW.context_id IS NULL THEN
      INSERT INTO private.assertion_contexts (tenant_id, context_kind, scope_id)
      VALUES (NEW.tenant_id, 'TENANT_GLOBAL', NULL)
      ON CONFLICT (tenant_id) WHERE context_kind = 'TENANT_GLOBAL' DO NOTHING;
      SELECT c.context_id INTO NEW.context_id
        FROM private.assertion_contexts c
       WHERE c.tenant_id = NEW.tenant_id AND c.context_kind = 'TENANT_GLOBAL';
    END IF;
  END IF;
  IF NEW.single_valued IS NULL OR NEW.time_mode IS NULL THEN
    SELECT p.single_valued, p.time_mode INTO v_single, v_mode
      FROM private.relation_predicates p
     WHERE p.relation_kind = NEW.relation_kind;
    IF NEW.single_valued IS NULL THEN
      NEW.single_valued := v_single;
    END IF;
    IF NEW.time_mode IS NULL THEN
      NEW.time_mode := v_mode;
    END IF;
  END IF;
  IF coalesce(NEW.dependency_count, 0) = 0 AND cardinality(NEW.factual_evidence_ids) > 0 THEN
    NEW.dependency_count := cardinality(NEW.factual_evidence_ids);
    CREATE TEMP TABLE IF NOT EXISTS humaux_relation_legacy_evidence (
      table_name text NOT NULL,
      tenant_id uuid NOT NULL,
      relation_id uuid NOT NULL,
      revision bigint NOT NULL,
      PRIMARY KEY (table_name, tenant_id, relation_id, revision)
    ) ON COMMIT DROP;
    INSERT INTO humaux_relation_legacy_evidence (table_name, tenant_id, relation_id, revision)
    VALUES (TG_TABLE_NAME, NEW.tenant_id, NEW.relation_id, NEW.revision)
    ON CONFLICT DO NOTHING;
  ELSIF NEW.dependency_count IS NULL THEN
    NEW.dependency_count := 0;
  END IF;

  IF NEW.revision > 1 THEN
    EXECUTE format(
      'SELECT recorded_at FROM %I.%I WHERE tenant_id = $1 AND relation_id = $2 AND revision = $3',
      TG_TABLE_SCHEMA, TG_TABLE_NAME
    ) INTO v_pred_recorded USING NEW.tenant_id, NEW.relation_id, NEW.revision - 1;
    v_cut := NEW.recorded_at;
    IF v_pred_recorded IS NOT NULL AND v_pred_recorded > v_cut THEN
      v_cut := v_pred_recorded;
      NEW.recorded_at := v_cut;
    END IF;
    EXECUTE format(
      'UPDATE %I.%I SET known_to = $1 WHERE tenant_id = $2 AND relation_id = $3 AND revision = $4 AND known_to IS NULL',
      TG_TABLE_SCHEMA, TG_TABLE_NAME
    ) USING v_cut, NEW.tenant_id, NEW.relation_id, NEW.revision - 1;
  END IF;
  RETURN NEW;
END;
$$;

CREATE FUNCTION private.relation_evidence_child_table(p_pair text) RETURNS text
LANGUAGE sql IMMUTABLE STRICT PARALLEL SAFE SET search_path = pg_catalog
AS $$
  SELECT CASE p_pair
    WHEN 'project_task_relations' THEN 'project_task_relation_evidence'
    WHEN 'project_subject_relations' THEN 'project_subject_relation_evidence'
    WHEN 'subject_relations' THEN 'subject_relation_evidence'
  END
$$;

-- Invoker rights: the BEFORE INSERT guard creates pg_temp.humaux_relation_legacy_evidence as the
-- inserting role, and a SECURITY DEFINER owner cannot read that session temp table.
CREATE FUNCTION private.fill_legacy_relation_evidence() RETURNS trigger
LANGUAGE plpgsql SET search_path = pg_catalog, private
AS $$
DECLARE
  v_child text := private.relation_evidence_child_table(TG_TABLE_NAME);
  v_prev text := current_setting('humaux.tenant_id', true);
BEGIN
  PERFORM set_config('humaux.tenant_id', NEW.tenant_id::text, true);
  IF to_regclass('pg_temp.humaux_relation_legacy_evidence') IS NULL THEN
    PERFORM set_config('humaux.tenant_id', coalesce(v_prev, ''), true);
    RETURN NEW;
  END IF;
  IF NOT EXISTS (
    SELECT 1 FROM humaux_relation_legacy_evidence
     WHERE table_name = TG_TABLE_NAME
       AND tenant_id = NEW.tenant_id
       AND relation_id = NEW.relation_id
       AND revision = NEW.revision
  ) THEN
    PERFORM set_config('humaux.tenant_id', coalesce(v_prev, ''), true);
    RETURN NEW;
  END IF;
  EXECUTE format(
    'INSERT INTO private.%I (tenant_id, relation_id, revision, evidence_id)
     SELECT $1, $2, $3, e.evidence_id
       FROM unnest($4::uuid[]) AS e(evidence_id)
     ON CONFLICT DO NOTHING',
    v_child
  ) USING NEW.tenant_id, NEW.relation_id, NEW.revision, NEW.factual_evidence_ids;
  PERFORM set_config('humaux.tenant_id', coalesce(v_prev, ''), true);
  RETURN NEW;
END;
$$;

CREATE FUNCTION private.check_relation_dependency_count() RETURNS trigger
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, private
AS $$
DECLARE
  v_child text := private.relation_evidence_child_table(TG_TABLE_NAME);
  v_count integer;
  v_prev text := current_setting('humaux.tenant_id', true);
BEGIN
  PERFORM set_config('humaux.tenant_id', NEW.tenant_id::text, true);
  EXECUTE format(
    'SELECT count(*) FROM private.%I WHERE tenant_id = $1 AND relation_id = $2 AND revision = $3',
    v_child
  ) INTO v_count USING NEW.tenant_id, NEW.relation_id, NEW.revision;
  IF v_count IS DISTINCT FROM NEW.dependency_count THEN
    PERFORM set_config('humaux.tenant_id', coalesce(v_prev, ''), true);
    RAISE EXCEPTION '%: dependency_count % disagrees with % evidence rows',
      TG_TABLE_NAME, NEW.dependency_count, v_count
      USING ERRCODE = '23514';
  END IF;
  PERFORM set_config('humaux.tenant_id', coalesce(v_prev, ''), true);
  RETURN NEW;
END;
$$;

CREATE FUNCTION private.check_relation_evidence_dependency_count() RETURNS trigger
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, private
AS $$
DECLARE
  v_parent text := CASE TG_TABLE_NAME
    WHEN 'project_task_relation_evidence' THEN 'project_task_relations'
    WHEN 'project_subject_relation_evidence' THEN 'project_subject_relations'
    WHEN 'subject_relation_evidence' THEN 'subject_relations'
  END;
  v_expected integer;
  v_count integer;
  v_prev text := current_setting('humaux.tenant_id', true);
BEGIN
  PERFORM set_config('humaux.tenant_id', NEW.tenant_id::text, true);
  EXECUTE format(
    'SELECT dependency_count FROM private.%I WHERE tenant_id = $1 AND relation_id = $2 AND revision = $3',
    v_parent
  ) INTO v_expected USING NEW.tenant_id, NEW.relation_id, NEW.revision;
  EXECUTE format(
    'SELECT count(*) FROM private.%I WHERE tenant_id = $1 AND relation_id = $2 AND revision = $3',
    TG_TABLE_NAME
  ) INTO v_count USING NEW.tenant_id, NEW.relation_id, NEW.revision;
  IF v_expected IS NULL OR v_count IS DISTINCT FROM v_expected THEN
    PERFORM set_config('humaux.tenant_id', coalesce(v_prev, ''), true);
    RAISE EXCEPTION '%: evidence count % disagrees with parent dependency_count %',
      TG_TABLE_NAME, v_count, v_expected
      USING ERRCODE = '23514';
  END IF;
  PERFORM set_config('humaux.tenant_id', coalesce(v_prev, ''), true);
  RETURN NEW;
END;
$$;

CREATE TABLE private.project_task_relation_evidence (
  tenant_id uuid NOT NULL,
  relation_id uuid NOT NULL,
  revision bigint NOT NULL,
  evidence_id uuid NOT NULL,
  CONSTRAINT project_task_relation_evidence_pkey
    PRIMARY KEY (tenant_id, relation_id, revision, evidence_id),
  CONSTRAINT project_task_relation_evidence_revision_fkey
    FOREIGN KEY (tenant_id, relation_id, revision)
    REFERENCES private.project_task_relations (tenant_id, relation_id, revision),
  CONSTRAINT project_task_relation_evidence_evidence_fkey
    FOREIGN KEY (tenant_id, evidence_id)
    REFERENCES private.evidence_objects (tenant_id, evidence_id)
);

CREATE TABLE private.project_subject_relation_evidence (
  tenant_id uuid NOT NULL,
  relation_id uuid NOT NULL,
  revision bigint NOT NULL,
  evidence_id uuid NOT NULL,
  CONSTRAINT project_subject_relation_evidence_pkey
    PRIMARY KEY (tenant_id, relation_id, revision, evidence_id),
  CONSTRAINT project_subject_relation_evidence_revision_fkey
    FOREIGN KEY (tenant_id, relation_id, revision)
    REFERENCES private.project_subject_relations (tenant_id, relation_id, revision),
  CONSTRAINT project_subject_relation_evidence_evidence_fkey
    FOREIGN KEY (tenant_id, evidence_id)
    REFERENCES private.evidence_objects (tenant_id, evidence_id)
);

CREATE TABLE private.subject_relation_evidence (
  tenant_id uuid NOT NULL,
  relation_id uuid NOT NULL,
  revision bigint NOT NULL,
  evidence_id uuid NOT NULL,
  CONSTRAINT subject_relation_evidence_pkey
    PRIMARY KEY (tenant_id, relation_id, revision, evidence_id),
  CONSTRAINT subject_relation_evidence_revision_fkey
    FOREIGN KEY (tenant_id, relation_id, revision)
    REFERENCES private.subject_relations (tenant_id, relation_id, revision),
  CONSTRAINT subject_relation_evidence_evidence_fkey
    FOREIGN KEY (tenant_id, evidence_id)
    REFERENCES private.evidence_objects (tenant_id, evidence_id)
);

INSERT INTO private.project_task_relation_evidence (tenant_id, relation_id, revision, evidence_id)
SELECT r.tenant_id, r.relation_id, r.revision, e.evidence_id
  FROM private.project_task_relations r
  CROSS JOIN LATERAL unnest(r.factual_evidence_ids) AS e(evidence_id);

INSERT INTO private.project_subject_relation_evidence (tenant_id, relation_id, revision, evidence_id)
SELECT r.tenant_id, r.relation_id, r.revision, e.evidence_id
  FROM private.project_subject_relations r
  CROSS JOIN LATERAL unnest(r.factual_evidence_ids) AS e(evidence_id);

INSERT INTO private.subject_relation_evidence (tenant_id, relation_id, revision, evidence_id)
SELECT r.tenant_id, r.relation_id, r.revision, e.evidence_id
  FROM private.subject_relations r
  CROSS JOIN LATERAL unnest(r.factual_evidence_ids) AS e(evidence_id);

CREATE TRIGGER project_task_relation_evidence_immutable
  BEFORE UPDATE OR DELETE ON private.project_task_relation_evidence
  FOR EACH ROW EXECUTE FUNCTION private.reject_bitemporal_mutation();
CREATE TRIGGER project_task_relation_evidence_immutable_truncate
  BEFORE TRUNCATE ON private.project_task_relation_evidence
  FOR EACH STATEMENT EXECUTE FUNCTION private.reject_bitemporal_mutation();
CREATE TRIGGER project_subject_relation_evidence_immutable
  BEFORE UPDATE OR DELETE ON private.project_subject_relation_evidence
  FOR EACH ROW EXECUTE FUNCTION private.reject_bitemporal_mutation();
CREATE TRIGGER project_subject_relation_evidence_immutable_truncate
  BEFORE TRUNCATE ON private.project_subject_relation_evidence
  FOR EACH STATEMENT EXECUTE FUNCTION private.reject_bitemporal_mutation();
CREATE TRIGGER subject_relation_evidence_immutable
  BEFORE UPDATE OR DELETE ON private.subject_relation_evidence
  FOR EACH ROW EXECUTE FUNCTION private.reject_bitemporal_mutation();
CREATE TRIGGER subject_relation_evidence_immutable_truncate
  BEFORE TRUNCATE ON private.subject_relation_evidence
  FOR EACH STATEMENT EXECUTE FUNCTION private.reject_bitemporal_mutation();

CREATE TRIGGER project_task_relations_append_only
  BEFORE UPDATE OR DELETE ON private.project_task_relations
  FOR EACH ROW EXECUTE FUNCTION private.reject_relation_revision_change();
CREATE TRIGGER project_subject_relations_append_only
  BEFORE UPDATE OR DELETE ON private.project_subject_relations
  FOR EACH ROW EXECUTE FUNCTION private.reject_relation_revision_change();
CREATE TRIGGER subject_relations_append_only
  BEFORE UPDATE OR DELETE ON private.subject_relations
  FOR EACH ROW EXECUTE FUNCTION private.reject_relation_revision_change();

CREATE TRIGGER project_task_relations_legacy_evidence
  AFTER INSERT ON private.project_task_relations
  FOR EACH ROW EXECUTE FUNCTION private.fill_legacy_relation_evidence();
CREATE TRIGGER project_subject_relations_legacy_evidence
  AFTER INSERT ON private.project_subject_relations
  FOR EACH ROW EXECUTE FUNCTION private.fill_legacy_relation_evidence();
CREATE TRIGGER subject_relations_legacy_evidence
  AFTER INSERT ON private.subject_relations
  FOR EACH ROW EXECUTE FUNCTION private.fill_legacy_relation_evidence();

CREATE CONSTRAINT TRIGGER project_task_relations_dependency_count
  AFTER INSERT ON private.project_task_relations
  DEFERRABLE INITIALLY DEFERRED
  FOR EACH ROW EXECUTE FUNCTION private.check_relation_dependency_count();
CREATE CONSTRAINT TRIGGER project_subject_relations_dependency_count
  AFTER INSERT ON private.project_subject_relations
  DEFERRABLE INITIALLY DEFERRED
  FOR EACH ROW EXECUTE FUNCTION private.check_relation_dependency_count();
CREATE CONSTRAINT TRIGGER subject_relations_dependency_count
  AFTER INSERT ON private.subject_relations
  DEFERRABLE INITIALLY DEFERRED
  FOR EACH ROW EXECUTE FUNCTION private.check_relation_dependency_count();

CREATE CONSTRAINT TRIGGER project_task_relation_evidence_dependency_count
  AFTER INSERT ON private.project_task_relation_evidence
  DEFERRABLE INITIALLY DEFERRED
  FOR EACH ROW EXECUTE FUNCTION private.check_relation_evidence_dependency_count();
CREATE CONSTRAINT TRIGGER project_subject_relation_evidence_dependency_count
  AFTER INSERT ON private.project_subject_relation_evidence
  DEFERRABLE INITIALLY DEFERRED
  FOR EACH ROW EXECUTE FUNCTION private.check_relation_evidence_dependency_count();
CREATE CONSTRAINT TRIGGER subject_relation_evidence_dependency_count
  AFTER INSERT ON private.subject_relation_evidence
  DEFERRABLE INITIALLY DEFERRED
  FOR EACH ROW EXECUTE FUNCTION private.check_relation_evidence_dependency_count();

CREATE TABLE private.assertion_conflict_events (
  conflict_event_id uuid PRIMARY KEY DEFAULT uuidv7(),
  tenant_id uuid NOT NULL,
  relation_pair text NOT NULL,
  relation_id uuid NOT NULL,
  revision bigint NOT NULL,
  conflict_kind text NOT NULL,
  resolution_status text NOT NULL,
  detail_code text NOT NULL,
  created_at timestamptz NOT NULL DEFAULT now(),
  CONSTRAINT assertion_conflict_events_pair_check
    CHECK (relation_pair IN ('PROJECT_TASK', 'PROJECT_SUBJECT', 'SUBJECT_SUBJECT')),
  CONSTRAINT assertion_conflict_events_revision_positive CHECK (revision >= 1),
  CONSTRAINT assertion_conflict_events_kind_check
    CHECK (conflict_kind IN ('STRUCTURAL_BLOCKED', 'SEMANTIC_OPEN')),
  CONSTRAINT assertion_conflict_events_status_check
    CHECK (resolution_status IN ('OPEN', 'RESOLVED_BY_RULE', 'RESOLVED_BY_USER', 'DISMISSED')),
  CONSTRAINT assertion_conflict_events_detail_present
    CHECK (char_length(btrim(detail_code)) > 0),
  CONSTRAINT assertion_conflict_events_idempotency_key
    UNIQUE (tenant_id, relation_pair, relation_id, revision, conflict_kind)
);

CREATE TRIGGER assertion_conflict_events_immutable
  BEFORE UPDATE OR DELETE ON private.assertion_conflict_events
  FOR EACH ROW EXECUTE FUNCTION private.reject_bitemporal_mutation();
CREATE TRIGGER assertion_conflict_events_immutable_truncate
  BEFORE TRUNCATE ON private.assertion_conflict_events
  FOR EACH STATEMENT EXECUTE FUNCTION private.reject_bitemporal_mutation();

DO $child_rls$
DECLARE
  t text;
BEGIN
  FOREACH t IN ARRAY ARRAY[
    'project_task_relation_evidence',
    'project_subject_relation_evidence',
    'subject_relation_evidence',
    'assertion_conflict_events'
  ] LOOP
    EXECUTE format('ALTER TABLE private.%I OWNER TO role_migration_owner', t);
    EXECUTE format('ALTER TABLE private.%I ENABLE ROW LEVEL SECURITY', t);
    EXECUTE format('ALTER TABLE private.%I FORCE ROW LEVEL SECURITY', t);
    EXECUTE format(
      'CREATE POLICY tenant_isolation ON private.%I
         USING (tenant_id = NULLIF(current_setting(''humaux.tenant_id'', true), '''')::uuid)
         WITH CHECK (tenant_id = NULLIF(current_setting(''humaux.tenant_id'', true), '''')::uuid)',
      t
    );
    EXECUTE format(
      'REVOKE ALL ON private.%I FROM PUBLIC, role_gateway, role_private_worker, role_consolidation_worker, role_public_worker, role_retrieval_worker, role_batch_issuer, role_maintenance, role_admin',
      t
    );
    EXECUTE format('GRANT SELECT, INSERT ON private.%I TO role_gateway', t);
    EXECUTE format(
      'GRANT SELECT ON private.%I TO role_private_worker, role_consolidation_worker, role_retrieval_worker, role_maintenance',
      t
    );
  END LOOP;
END
$child_rls$;

ALTER TABLE private.project_task_relation_evidence OWNER TO role_migration_owner;
ALTER TABLE private.project_subject_relation_evidence OWNER TO role_migration_owner;
ALTER TABLE private.subject_relation_evidence OWNER TO role_migration_owner;
ALTER TABLE private.assertion_conflict_events OWNER TO role_migration_owner;

ALTER FUNCTION private.reject_relation_revision_change() OWNER TO role_migration_owner;
ALTER FUNCTION private.relation_revision_guard() OWNER TO role_migration_owner;
ALTER FUNCTION private.relation_evidence_child_table(text) OWNER TO role_migration_owner;
ALTER FUNCTION private.fill_legacy_relation_evidence() OWNER TO role_migration_owner;
ALTER FUNCTION private.check_relation_dependency_count() OWNER TO role_migration_owner;
ALTER FUNCTION private.check_relation_evidence_dependency_count() OWNER TO role_migration_owner;
REVOKE ALL ON FUNCTION private.relation_evidence_child_table(text) FROM PUBLIC;
-- The invoker-rights legacy fill calls this helper as the inserting role.
GRANT EXECUTE ON FUNCTION private.relation_evidence_child_table(text) TO role_gateway;
REVOKE ALL ON FUNCTION private.fill_legacy_relation_evidence() FROM PUBLIC;
REVOKE ALL ON FUNCTION private.check_relation_dependency_count() FROM PUBLIC;
REVOKE ALL ON FUNCTION private.check_relation_evidence_dependency_count() FROM PUBLIC;

GRANT UPDATE (known_to) ON private.project_task_relations TO role_gateway;
GRANT UPDATE (known_to) ON private.project_subject_relations TO role_gateway;
GRANT UPDATE (known_to) ON private.subject_relations TO role_gateway;

COMMENT ON TABLE private.relation_predicates IS
  'ADR-0145 D5: shared closed predicate dictionary. Single-valued predicates are TEMPORAL. KNOWLEDGE backup.';
COMMENT ON TABLE private.assertion_contexts IS
  'ADR-0145 D5: tenant-scoped assertion context. One TENANT_GLOBAL row per tenant. KNOWLEDGE backup.';
COMMENT ON TABLE private.project_task_relation_evidence IS
  'ADR-0145 D6: factual evidence children of project_task_relations. KNOWLEDGE backup.';
COMMENT ON TABLE private.project_subject_relation_evidence IS
  'ADR-0145 D6: factual evidence children of project_subject_relations. KNOWLEDGE backup.';
COMMENT ON TABLE private.subject_relation_evidence IS
  'ADR-0145 D6: factual evidence children of subject_relations. KNOWLEDGE backup.';
COMMENT ON TABLE private.assertion_conflict_events IS
  'ADR-0145 D7: append-only assertion conflict events, idempotent by pair, relation, revision, and kind. KNOWLEDGE backup.';
