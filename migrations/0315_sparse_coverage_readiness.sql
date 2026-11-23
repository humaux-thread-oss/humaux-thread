-- ADR-0140 D-G / 1u: old checkpoints and reports carry no U6 evidence.
ALTER TABLE projection.stream_checkpoints ADD COLUMN IF NOT EXISTS sparse_activation uuid;

CREATE OR REPLACE FUNCTION projection.rotate_sparse_activation() RETURNS trigger
LANGUAGE plpgsql SET search_path = pg_catalog
AS $$
BEGIN
  NEW.sparse_activation := uuidv7();
  RETURN NEW;
END;
$$;
ALTER FUNCTION projection.rotate_sparse_activation() OWNER TO role_migration_owner;
REVOKE ALL ON FUNCTION projection.rotate_sparse_activation() FROM PUBLIC;

CREATE OR REPLACE TRIGGER stream_checkpoints_rotate_sparse_activation
BEFORE UPDATE OF serving ON projection.stream_checkpoints
FOR EACH ROW WHEN (NOT OLD.serving AND NEW.serving)
EXECUTE FUNCTION projection.rotate_sparse_activation();

-- INVOKER would need access to the raw rebuild report. Keep that ACL and FORCE RLS intact.
CREATE OR REPLACE FUNCTION projection.sparse_coverage_identity(
  p_tenant uuid, p_scope_kind text, p_workspace uuid, p_domain text, p_kind text, p_version text,
  p_collection text, p_shard text, p_embedding_version text
) RETURNS bytea
LANGUAGE plpgsql STABLE SECURITY DEFINER SET search_path = pg_catalog
AS $$
BEGIN
  IF p_tenant IS NULL OR p_tenant::text IS DISTINCT FROM current_setting('humaux.tenant_id', true)
     OR p_workspace IS NULL OR p_workspace::text IS DISTINCT FROM current_setting('humaux.workspace_id', true) THEN
    RETURN NULL;
  END IF;

  RETURN (
    SELECT sha256(convert_to(jsonb_build_array(
      k.tenant_id, k.scope_kind, k.scope_id, k.domain, k.projection_kind, k.projection_version,
      k.sparse_activation, r.run_id, r.generation, encode(r.fingerprint_sha256, 'hex'), r.boundary_seq,
      r.closed_boundary_seq, r.report->'sparse_coverage'->'placement'
    )::text, 'UTF8'))
    FROM projection.stream_checkpoints k
    JOIN projection.tenant_placements p
      ON p.tenant_id = k.tenant_id AND p.projection_family = 'private_memory_v1'
    CROSS JOIN LATERAL (
      SELECT x.run_id, x.generation, x.fingerprint_sha256, x.boundary_seq, x.closed_at,
             x.closed_boundary_seq, x.verdict, x.report
      FROM projection.rebuild_runs x
      WHERE (x.tenant_id, x.scope_kind, x.scope_id, x.domain, x.projection_kind, x.projection_version) =
            (k.tenant_id, k.scope_kind, k.scope_id, k.domain, k.projection_kind, k.projection_version)
      ORDER BY x.generation DESC LIMIT 1
    ) r
    JOIN projection.embedding_fingerprints f
      ON f.embedding_version = p_embedding_version AND f.fingerprint_sha256 = r.fingerprint_sha256
    WHERE k.tenant_id = current_setting('humaux.tenant_id')::uuid
      AND k.scope_kind = p_scope_kind AND k.scope_kind = 'workspace' AND k.scope_id = p_workspace
      AND k.domain = p_domain AND k.domain = 'private_memory'
      AND k.projection_kind = p_kind AND k.projection_kind = 'PRIVATE_MEMORY'
      AND k.projection_version = p_version AND k.serving AND k.sparse_activation IS NOT NULL
      AND p.collection_name = p_collection AND p.shard_key IS NOT DISTINCT FROM p_shard
      AND r.closed_at IS NOT NULL AND r.verdict = 'equivalent'
      AND r.report->'run_id' = to_jsonb(r.run_id) AND r.report->'generation' = to_jsonb(r.generation)
      AND r.report->'boundary_seq' = to_jsonb(r.boundary_seq)
      AND r.report->'h2' = to_jsonb(r.closed_boundary_seq)
      AND r.report->'sparse_coverage'->'activation' = to_jsonb(k.sparse_activation)
      AND r.report->'sparse_coverage'->'placement' = jsonb_build_array(
        p.collection_name, p.shard_key, p.placement_class, p.promotion_state, extract(epoch FROM p.placed_at))
      AND r.report->'sparse_coverage'->>'embedding_version' = p_embedding_version
      AND jsonb_typeof(r.report->'bm25_missing_points') = 'number'
      AND r.report->>'bm25_missing_points' = '0'
      AND jsonb_typeof(r.report->'sparse_coverage'->'strays') = 'number'
      AND r.report->'sparse_coverage'->>'strays' = '0'
  );
END;
$$;
ALTER FUNCTION projection.sparse_coverage_identity(uuid, text, uuid, text, text, text, text, text, text)
  OWNER TO role_migration_owner;
REVOKE ALL ON FUNCTION projection.sparse_coverage_identity(uuid, text, uuid, text, text, text, text, text, text)
  FROM PUBLIC;
GRANT EXECUTE ON FUNCTION projection.sparse_coverage_identity(uuid, text, uuid, text, text, text, text, text, text)
  TO role_gateway;
