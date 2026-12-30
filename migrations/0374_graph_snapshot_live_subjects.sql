-- ADR-0147 / ADR-0145: consolidation export may learn live ABOUT subject ids
-- without SELECT on private.subjects. Mentions supply no fact edge. Merged
-- subjects stay out of the snapshot.

CREATE FUNCTION private.graph_snapshot_live_memory_subjects(
  p_tenant uuid,
  p_memory_ids uuid[]
) RETURNS TABLE (memory_id uuid, subject_id uuid)
LANGUAGE plpgsql
STABLE
SECURITY DEFINER
SET search_path = pg_catalog
AS $$
BEGIN
  IF p_tenant IS NULL
     OR p_tenant IS DISTINCT FROM NULLIF(current_setting('humaux.tenant_id', true), '')::uuid THEN
    RAISE EXCEPTION 'tenant_context_mismatch' USING ERRCODE = '42501';
  END IF;
  RETURN QUERY
  SELECT ms.memory_id, ms.subject_id
    FROM private.memory_subjects ms
    JOIN private.subjects s
      ON s.tenant_id = ms.tenant_id AND s.subject_id = ms.subject_id
   WHERE ms.tenant_id = p_tenant
     AND ms.memory_id = ANY (p_memory_ids)
     AND ms.relation = 'ABOUT'
     AND s.merged_into IS NULL;
END;
$$;

ALTER FUNCTION private.graph_snapshot_live_memory_subjects(uuid, uuid[])
  OWNER TO role_migration_owner;
REVOKE ALL ON FUNCTION private.graph_snapshot_live_memory_subjects(uuid, uuid[])
  FROM PUBLIC;
GRANT EXECUTE ON FUNCTION private.graph_snapshot_live_memory_subjects(uuid, uuid[])
  TO role_consolidation_worker;

COMMENT ON FUNCTION private.graph_snapshot_live_memory_subjects(uuid, uuid[]) IS
  'ADR-0147: live ABOUT memory-subject ids for snapshot export. Returns only memory_id and subject_id. EXECUTE is role_consolidation_worker. Does not grant SELECT on private.subjects.';
