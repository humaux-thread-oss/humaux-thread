-- ADR-0090 D-A / ADR-0110 D-F: project attribution can add exclusion seeds only.
-- Resolve the latest revision before dropping retractions so an older edge cannot resurface.
CREATE OR REPLACE FUNCTION private.contribution_eligibility(p_tenant_id uuid, p_memory_id uuid) RETURNS text
LANGUAGE plpgsql STABLE SECURITY DEFINER SET search_path = pg_catalog, pg_temp
AS $$
DECLARE
  v_status text;
  v_archived timestamptz;
  v_note_kind text;
  v_unit text;
  v_notice integer;
  v_closure uuid[];
BEGIN
  IF p_tenant_id IS NULL
     OR p_tenant_id IS DISTINCT FROM NULLIF(current_setting('humaux.tenant_id', true), '')::uuid THEN
    RAISE EXCEPTION 'tenant_context_mismatch' USING ERRCODE = '42501';
  END IF;

  SELECT m.status, m.archived_at, m.note_kind INTO v_status, v_archived, v_note_kind
    FROM private.memory_records m
   WHERE m.tenant_id = p_tenant_id AND m.memory_id = p_memory_id;
  IF NOT FOUND THEN
    RETURN 'NOT_FOUND';
  END IF;
  IF v_status <> 'active' OR v_archived IS NOT NULL THEN
    RETURN 'NOT_ACTIVE';
  END IF;

  v_unit := private.contribution_unit_type(v_note_kind);
  IF v_unit IS NULL THEN
    RETURN 'KIND_NOT_MAPPED';
  END IF;
  v_notice := control.current_contribution_notice();
  IF v_notice IS NULL THEN
    RETURN 'NO_NOTICE';
  END IF;
  IF NOT EXISTS (SELECT 1 FROM control.contribution_notices n
                  WHERE n.notice_version = v_notice AND v_unit = ANY (n.scope_categories)) THEN
    RETURN 'CATEGORY_NOT_IN_NOTICE';
  END IF;

  SELECT coalesce(array_agg(me.evidence_id), ARRAY[]::uuid[]) INTO v_closure
    FROM private.memory_evidence me
   WHERE me.memory_id = p_memory_id;
  IF cardinality(v_closure) = 0 THEN
    RETURN 'NO_EVIDENCE';
  END IF;
  IF EXISTS (SELECT 1
               FROM ops.outbox ob
               JOIN projection.stream_log sl
                 ON sl.tenant_id = ob.tenant_id AND sl.commit_seq = ob.commit_seq
              WHERE ob.tenant_id = p_tenant_id
                AND ob.evidence_id = ANY (v_closure)
                AND sl.state = 'TOMBSTONED') THEN
    RETURN 'EVIDENCE_DELETED';
  END IF;
  IF EXISTS (SELECT 1
               FROM unnest(v_closure) AS c(evidence_id)
               LEFT JOIN private.evidence_objects eo
                 ON eo.tenant_id = p_tenant_id AND eo.evidence_id = c.evidence_id
              WHERE eo.data_class IS NULL OR eo.data_class NOT IN ('PUBLIC', 'INTERNAL')) THEN
    RETURN 'DATA_CLASS';
  END IF;
  IF EXISTS (SELECT 1 FROM private.memory_affects a
              WHERE a.tenant_id = p_tenant_id AND a.memory_id = p_memory_id)
     OR EXISTS (SELECT 1 FROM private.evidence_affects ea
                 WHERE ea.tenant_id = p_tenant_id AND ea.evidence_id = ANY (v_closure)) THEN
    RETURN 'AFFECT';
  END IF;
  IF EXISTS (WITH RECURSIVE
               seed(subject_id) AS (
                 SELECT ms.subject_id FROM private.memory_subjects ms
                  WHERE ms.tenant_id = p_tenant_id AND ms.memory_id = p_memory_id
                 UNION
                 SELECT mm.subject_id FROM private.memory_subject_mentions mm
                  WHERE mm.tenant_id = p_tenant_id AND mm.memory_id = p_memory_id
                 UNION
                 SELECT es.subject_id FROM private.evidence_subjects es
                  WHERE es.tenant_id = p_tenant_id AND es.evidence_id = ANY (v_closure)
                 UNION
                 SELECT pr.dst_id
                   FROM (SELECT DISTINCT ON (r.relation_id) r.src_id, r.dst_id, r.relation_kind, r.valid
                           FROM private.project_subject_relations r
                          WHERE r.tenant_id = p_tenant_id
                          ORDER BY r.relation_id, r.revision DESC) pr
                  WHERE pr.relation_kind IN ('SERVES', 'TARGETS')
                    AND pr.valid <> '{}'::tstzmultirange
                    AND private.memory_in_project(p_tenant_id, p_memory_id, pr.src_id)),
               edge(src_id, dst_id) AS (
                 SELECT r.src_id, r.dst_id
                   FROM private.subject_relations r
                  WHERE r.tenant_id = p_tenant_id
                    AND r.relation_kind IN ('OWNED_BY', 'PART_OF')
                    AND r.valid <> '{}'::tstzmultirange
                    AND r.revision = (SELECT max(c.revision) FROM private.subject_relations c
                                       WHERE c.tenant_id = r.tenant_id AND c.relation_id = r.relation_id)),
               reached(subject_id) AS (
                 SELECT seed.subject_id FROM seed
                 UNION
                 SELECT edge.dst_id FROM reached JOIN edge ON edge.src_id = reached.subject_id)
             SELECT 1
               FROM reached
               JOIN private.subjects s
                 ON s.tenant_id = p_tenant_id AND s.subject_id = reached.subject_id
              WHERE s.kind = 'PERSON'
                 OR EXISTS (SELECT 1 FROM private.subject_roles r
                             WHERE r.tenant_id = p_tenant_id AND r.subject_id = s.subject_id AND r.role = 'CUSTOMER')) THEN
    RETURN 'PERSON_OR_CUSTOMER_LINK';
  END IF;
  RETURN 'ELIGIBLE';
END;
$$;

COMMENT ON FUNCTION private.contribution_eligibility(uuid, uuid) IS
  'ADR-0090 D-A (0362): first failing check over the M07 closure, else ELIGIBLE. Subject links from the memory, '
  'its evidence and current SERVES/TARGETS edges of live attributed projects seed the outward OWNED_BY/PART_OF '
  'customer or person exclusion. Attribution never grants eligibility. Session tenant required. Private worker only.';
