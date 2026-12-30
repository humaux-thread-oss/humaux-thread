-- ADR-0147 / M28-C2a: derived offline graph snapshots, communities, and members.
-- ACL epoch stays nullable until M08 supplies an authoritative epoch. Serve-time
-- M08 recheck is independent of this pin. Restore or watermark mismatch marks STALE.

CREATE TABLE private.graph_snapshots (
  snapshot_id uuid NOT NULL DEFAULT uuidv7(),
  tenant_id uuid NOT NULL,
  scope_kind text NOT NULL,
  scope_id uuid NOT NULL,
  input_watermark bigint NOT NULL,
  acl_epoch text,
  valid_at timestamptz NOT NULL,
  known_at timestamptz NOT NULL,
  algorithm text NOT NULL,
  algorithm_version text NOT NULL,
  fixed_seed bigint NOT NULL,
  node_count integer NOT NULL DEFAULT 0,
  edge_count integer NOT NULL DEFAULT 0,
  community_count integer NOT NULL DEFAULT 0,
  completeness text NOT NULL,
  state text NOT NULL,
  invalidated_reason text,
  manifest_sha256 text NOT NULL,
  created_at timestamptz NOT NULL DEFAULT now(),
  ready_at timestamptz,
  CONSTRAINT graph_snapshots_pkey PRIMARY KEY (tenant_id, snapshot_id),
  CONSTRAINT graph_snapshots_scope_kind_check
    CHECK (scope_kind IN ('USER', 'WORKSPACE')),
  CONSTRAINT graph_snapshots_input_watermark_check CHECK (input_watermark >= 0),
  CONSTRAINT graph_snapshots_algorithm_present
    CHECK (char_length(btrim(algorithm)) > 0),
  CONSTRAINT graph_snapshots_algorithm_version_present
    CHECK (char_length(btrim(algorithm_version)) > 0),
  CONSTRAINT graph_snapshots_node_count_check CHECK (node_count >= 0),
  CONSTRAINT graph_snapshots_edge_count_check CHECK (edge_count >= 0),
  CONSTRAINT graph_snapshots_community_count_check CHECK (community_count >= 0),
  CONSTRAINT graph_snapshots_completeness_check
    CHECK (completeness IN ('COMPLETE', 'CAPPED', 'INCOMPLETE')),
  CONSTRAINT graph_snapshots_state_check
    CHECK (state IN ('BUILDING', 'READY', 'STALE')),
  CONSTRAINT graph_snapshots_manifest_sha256_check
    CHECK (manifest_sha256 ~ '^[0-9a-f]{64}$'),
  CONSTRAINT graph_snapshots_invalidated_reason_shape
    CHECK (
      (state = 'STALE'
        AND invalidated_reason IS NOT NULL
        AND char_length(btrim(invalidated_reason)) > 0)
      OR (state <> 'STALE' AND invalidated_reason IS NULL)
    ),
  CONSTRAINT graph_snapshots_ready_at_shape
    CHECK (
      (state = 'BUILDING' AND ready_at IS NULL)
      OR (state = 'READY' AND ready_at IS NOT NULL)
      OR (state = 'STALE')
    ),
  CONSTRAINT graph_snapshots_incomplete_never_ready
    CHECK (NOT (state = 'READY' AND completeness = 'INCOMPLETE'))
);

CREATE TABLE private.graph_communities (
  tenant_id uuid NOT NULL,
  snapshot_id uuid NOT NULL,
  community_id uuid NOT NULL DEFAULT uuidv7(),
  community_ordinal integer NOT NULL,
  member_count integer NOT NULL,
  summary_digest text NOT NULL,
  created_at timestamptz NOT NULL DEFAULT now(),
  CONSTRAINT graph_communities_pkey
    PRIMARY KEY (tenant_id, snapshot_id, community_id),
  CONSTRAINT graph_communities_ordinal_key
    UNIQUE (tenant_id, snapshot_id, community_ordinal),
  CONSTRAINT graph_communities_ordinal_check CHECK (community_ordinal >= 0),
  CONSTRAINT graph_communities_member_count_check CHECK (member_count >= 0),
  CONSTRAINT graph_communities_summary_digest_check
    CHECK (summary_digest ~ '^[0-9a-f]{64}$'),
  CONSTRAINT graph_communities_snapshot_fkey
    FOREIGN KEY (tenant_id, snapshot_id)
    REFERENCES private.graph_snapshots (tenant_id, snapshot_id)
);

CREATE TABLE private.graph_community_members (
  tenant_id uuid NOT NULL,
  snapshot_id uuid NOT NULL,
  community_id uuid NOT NULL,
  member_kind text NOT NULL,
  member_id uuid NOT NULL,
  created_at timestamptz NOT NULL DEFAULT now(),
  CONSTRAINT graph_community_members_pkey
    PRIMARY KEY (tenant_id, snapshot_id, community_id, member_kind, member_id),
  CONSTRAINT graph_community_members_kind_check
    CHECK (member_kind IN ('MEMORY', 'SUBJECT', 'PROJECT', 'TASK')),
  CONSTRAINT graph_community_members_community_fkey
    FOREIGN KEY (tenant_id, snapshot_id, community_id)
    REFERENCES private.graph_communities (tenant_id, snapshot_id, community_id)
);

CREATE FUNCTION private.reject_graph_derived_mutation() RETURNS trigger
LANGUAGE plpgsql SET search_path = pg_catalog AS $$
BEGIN
  RAISE EXCEPTION '% is immutable', TG_TABLE_NAME USING ERRCODE = '23514';
END;
$$;

CREATE FUNCTION private.guard_graph_snapshot() RETURNS trigger
LANGUAGE plpgsql SET search_path = pg_catalog AS $$
BEGIN
  IF TG_OP = 'DELETE' THEN
    RAISE EXCEPTION 'private.graph_snapshots is append-only; mark STALE instead'
      USING ERRCODE = '23514';
  END IF;
  IF TG_OP = 'INSERT' THEN
    IF NEW.state <> 'BUILDING' OR NEW.ready_at IS NOT NULL OR NEW.invalidated_reason IS NOT NULL THEN
      RAISE EXCEPTION 'private.graph_snapshots inserts must start BUILDING'
        USING ERRCODE = '23514';
    END IF;
    RETURN NEW;
  END IF;
  IF NEW.snapshot_id IS DISTINCT FROM OLD.snapshot_id
     OR NEW.tenant_id IS DISTINCT FROM OLD.tenant_id
     OR NEW.scope_kind IS DISTINCT FROM OLD.scope_kind
     OR NEW.scope_id IS DISTINCT FROM OLD.scope_id
     OR NEW.input_watermark IS DISTINCT FROM OLD.input_watermark
     OR NEW.acl_epoch IS DISTINCT FROM OLD.acl_epoch
     OR NEW.valid_at IS DISTINCT FROM OLD.valid_at
     OR NEW.known_at IS DISTINCT FROM OLD.known_at
     OR NEW.algorithm IS DISTINCT FROM OLD.algorithm
     OR NEW.algorithm_version IS DISTINCT FROM OLD.algorithm_version
     OR NEW.fixed_seed IS DISTINCT FROM OLD.fixed_seed
     OR NEW.manifest_sha256 IS DISTINCT FROM OLD.manifest_sha256
     OR NEW.created_at IS DISTINCT FROM OLD.created_at THEN
    RAISE EXCEPTION 'private.graph_snapshots pin fields are immutable'
      USING ERRCODE = '23514';
  END IF;
  IF OLD.state = 'STALE' THEN
    RAISE EXCEPTION 'private.graph_snapshots STALE is terminal' USING ERRCODE = '23514';
  END IF;
  IF OLD.state = 'BUILDING' AND NEW.state = 'BUILDING' THEN
    IF NEW.ready_at IS NOT NULL OR NEW.invalidated_reason IS NOT NULL THEN
      RAISE EXCEPTION 'private.graph_snapshots BUILDING cannot set ready_at or invalidated_reason'
        USING ERRCODE = '23514';
    END IF;
    RETURN NEW;
  END IF;
  IF OLD.state = 'BUILDING' AND NEW.state = 'READY' THEN
    IF NEW.completeness = 'INCOMPLETE' THEN
      RAISE EXCEPTION 'private.graph_snapshots INCOMPLETE cannot become READY'
        USING ERRCODE = '23514';
    END IF;
    IF NEW.ready_at IS NULL THEN
      NEW.ready_at := now();
    END IF;
    IF NEW.invalidated_reason IS NOT NULL THEN
      RAISE EXCEPTION 'private.graph_snapshots READY cannot carry invalidated_reason'
        USING ERRCODE = '23514';
    END IF;
    RETURN NEW;
  END IF;
  IF OLD.state IN ('BUILDING', 'READY') AND NEW.state = 'STALE' THEN
    IF NEW.invalidated_reason IS NULL OR char_length(btrim(NEW.invalidated_reason)) = 0 THEN
      RAISE EXCEPTION 'private.graph_snapshots STALE requires invalidated_reason'
        USING ERRCODE = '23514';
    END IF;
    IF OLD.state = 'READY' AND NEW.ready_at IS DISTINCT FROM OLD.ready_at THEN
      RAISE EXCEPTION 'private.graph_snapshots ready_at is immutable after READY'
        USING ERRCODE = '23514';
    END IF;
    IF NEW.node_count IS DISTINCT FROM OLD.node_count
       OR NEW.edge_count IS DISTINCT FROM OLD.edge_count
       OR NEW.community_count IS DISTINCT FROM OLD.community_count
       OR NEW.completeness IS DISTINCT FROM OLD.completeness THEN
      RAISE EXCEPTION 'private.graph_snapshots counts freeze once the snapshot leaves BUILDING'
        USING ERRCODE = '23514';
    END IF;
    RETURN NEW;
  END IF;
  RAISE EXCEPTION 'private.graph_snapshots illegal state transition % -> %', OLD.state, NEW.state
    USING ERRCODE = '23514';
END;
$$;

CREATE FUNCTION private.guard_graph_community_insert() RETURNS trigger
LANGUAGE plpgsql SET search_path = pg_catalog, private AS $$
DECLARE
  parent_state text;
BEGIN
  IF TG_OP <> 'INSERT' THEN
    RAISE EXCEPTION '% is immutable', TG_TABLE_NAME USING ERRCODE = '23514';
  END IF;
  SELECT s.state INTO parent_state
    FROM private.graph_snapshots s
   WHERE s.tenant_id = NEW.tenant_id AND s.snapshot_id = NEW.snapshot_id;
  -- Missing parents, including cross-tenant snapshot ids, fall through to the composite FK.
  IF parent_state IS NULL THEN
    RETURN NEW;
  END IF;
  IF parent_state <> 'BUILDING' THEN
    RAISE EXCEPTION '% rows may be inserted only while the snapshot is BUILDING', TG_TABLE_NAME
      USING ERRCODE = '23514';
  END IF;
  RETURN NEW;
END;
$$;

ALTER FUNCTION private.reject_graph_derived_mutation() OWNER TO role_migration_owner;
ALTER FUNCTION private.guard_graph_snapshot() OWNER TO role_migration_owner;
ALTER FUNCTION private.guard_graph_community_insert() OWNER TO role_migration_owner;
REVOKE ALL ON FUNCTION private.reject_graph_derived_mutation() FROM PUBLIC;
REVOKE ALL ON FUNCTION private.guard_graph_snapshot() FROM PUBLIC;
REVOKE ALL ON FUNCTION private.guard_graph_community_insert() FROM PUBLIC;

CREATE TRIGGER graph_snapshots_guard
  BEFORE INSERT OR UPDATE OR DELETE ON private.graph_snapshots
  FOR EACH ROW EXECUTE FUNCTION private.guard_graph_snapshot();
CREATE TRIGGER graph_snapshots_immutable_truncate
  BEFORE TRUNCATE ON private.graph_snapshots
  FOR EACH STATEMENT EXECUTE FUNCTION private.reject_graph_derived_mutation();

CREATE TRIGGER graph_communities_insert_guard
  BEFORE INSERT ON private.graph_communities
  FOR EACH ROW EXECUTE FUNCTION private.guard_graph_community_insert();
CREATE TRIGGER graph_communities_immutable
  BEFORE UPDATE OR DELETE ON private.graph_communities
  FOR EACH ROW EXECUTE FUNCTION private.reject_graph_derived_mutation();
CREATE TRIGGER graph_communities_immutable_truncate
  BEFORE TRUNCATE ON private.graph_communities
  FOR EACH STATEMENT EXECUTE FUNCTION private.reject_graph_derived_mutation();

CREATE TRIGGER graph_community_members_insert_guard
  BEFORE INSERT ON private.graph_community_members
  FOR EACH ROW EXECUTE FUNCTION private.guard_graph_community_insert();
CREATE TRIGGER graph_community_members_immutable
  BEFORE UPDATE OR DELETE ON private.graph_community_members
  FOR EACH ROW EXECUTE FUNCTION private.reject_graph_derived_mutation();
CREATE TRIGGER graph_community_members_immutable_truncate
  BEFORE TRUNCATE ON private.graph_community_members
  FOR EACH STATEMENT EXECUTE FUNCTION private.reject_graph_derived_mutation();

ALTER TABLE private.graph_snapshots OWNER TO role_migration_owner;
ALTER TABLE private.graph_communities OWNER TO role_migration_owner;
ALTER TABLE private.graph_community_members OWNER TO role_migration_owner;

ALTER TABLE private.graph_snapshots ENABLE ROW LEVEL SECURITY;
ALTER TABLE private.graph_snapshots FORCE ROW LEVEL SECURITY;
ALTER TABLE private.graph_communities ENABLE ROW LEVEL SECURITY;
ALTER TABLE private.graph_communities FORCE ROW LEVEL SECURITY;
ALTER TABLE private.graph_community_members ENABLE ROW LEVEL SECURITY;
ALTER TABLE private.graph_community_members FORCE ROW LEVEL SECURITY;

CREATE POLICY tenant_isolation ON private.graph_snapshots
  USING (tenant_id = NULLIF(current_setting('humaux.tenant_id', true), '')::uuid)
  WITH CHECK (tenant_id = NULLIF(current_setting('humaux.tenant_id', true), '')::uuid);
CREATE POLICY tenant_isolation ON private.graph_communities
  USING (tenant_id = NULLIF(current_setting('humaux.tenant_id', true), '')::uuid)
  WITH CHECK (tenant_id = NULLIF(current_setting('humaux.tenant_id', true), '')::uuid);
CREATE POLICY tenant_isolation ON private.graph_community_members
  USING (tenant_id = NULLIF(current_setting('humaux.tenant_id', true), '')::uuid)
  WITH CHECK (tenant_id = NULLIF(current_setting('humaux.tenant_id', true), '')::uuid);

REVOKE ALL ON private.graph_snapshots, private.graph_communities, private.graph_community_members
  FROM PUBLIC, role_gateway, role_private_worker, role_consolidation_worker, role_public_worker,
       role_retrieval_worker, role_batch_issuer, role_maintenance, role_admin;

GRANT SELECT, INSERT, UPDATE ON private.graph_snapshots TO role_consolidation_worker;
GRANT SELECT, INSERT ON private.graph_communities, private.graph_community_members
  TO role_consolidation_worker;
GRANT SELECT ON private.graph_snapshots, private.graph_communities, private.graph_community_members
  TO role_gateway, role_retrieval_worker, role_private_worker;
GRANT SELECT, UPDATE ON private.graph_snapshots TO role_maintenance;
GRANT SELECT ON private.graph_communities, private.graph_community_members TO role_maintenance;

COMMENT ON TABLE private.graph_snapshots IS
  'ADR-0147: derived offline graph snapshot pinned to tenant, USER/WORKSPACE scope, M09 watermark, and nullable ACL epoch. EXCLUDED backup; restore watermark mismatch marks STALE.';
COMMENT ON TABLE private.graph_communities IS
  'ADR-0147: append-only communities of one BUILDING graph snapshot. EXCLUDED backup; rebuild from authorized facts.';
COMMENT ON TABLE private.graph_community_members IS
  'ADR-0147: append-only community members. Serve-time M08 recheck still applies. EXCLUDED backup.';
