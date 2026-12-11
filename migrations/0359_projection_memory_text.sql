-- ADR-0085 D-B: the invoker view needs these two Event columns. The restrictive policy also
-- applies to rows allowed by the existing PUBLIC policy; the dedicated permissive policy
-- allows the tenant-pinned worker to project private/workspace notes without impersonating a user.
CREATE POLICY events_retrieval_note_tenant ON private.events
  FOR SELECT TO role_retrieval_worker
  USING (EXISTS (
    SELECT FROM private.evidence_objects e
    WHERE e.evidence_id = events.event_id
      AND e.tenant_id = NULLIF(current_setting('humaux.tenant_id', true), '')::uuid
  ));

CREATE POLICY events_retrieval_projectable_note ON private.events
  AS RESTRICTIVE FOR SELECT TO role_retrieval_worker
  USING (
    jsonb_typeof(events.payload) = 'string'
    AND EXISTS (
      SELECT FROM private.identity_note_materializations n
      JOIN private.evidence_objects e
        ON e.tenant_id = n.tenant_id AND e.evidence_id = n.evidence_id
      JOIN private.memory_records m
        ON m.tenant_id = n.tenant_id AND m.memory_id = n.output_memory_id
      JOIN private.memory_evidence l
        ON l.memory_id = m.memory_id AND l.evidence_id = e.evidence_id AND l.role = 'PRIMARY'
      WHERE n.evidence_id = events.event_id
        AND n.tenant_id = NULLIF(current_setting('humaux.tenant_id', true), '')::uuid
        AND m.memory_type = 'NOTE' AND m.status = 'active' AND m.superseded_by IS NULL
        AND e.payload_sha256 IS NOT NULL AND e.data_class <> 'SECRET_MATERIAL'
        AND n.body_sha256 = sha256(convert_to(events.payload #>> '{}', 'UTF8'))
    )
  );

GRANT SELECT ON private.memory_text_v TO role_retrieval_worker;
GRANT SELECT (event_id, payload) ON private.events TO role_retrieval_worker;

SELECT control.partition_adopt_leaf('EVENTS', inhrelid::regclass)
  FROM pg_catalog.pg_inherits WHERE inhparent = 'private.events'::regclass
 ORDER BY inhrelid;

-- M10-6 / G-M07-3: the current 0322 ledger resolves the same text as the projection worker.
-- The 0240 slot and retirement arithmetic and 0322 service scope remain intact.
CREATE OR REPLACE FUNCTION projection.stream_point_ledger_scoped(
  p_tenant_id uuid,
  p_scope_kind text,
  p_scope_id uuid,
  p_domain text,
  p_projection_kind text,
  p_projection_version text,
  p_secret_class text,
  p_workspace_ids uuid[],
  p_stream_seqs bigint[],
  p_memory_ids uuid[]
) RETURNS TABLE (
  points_expected bigint,
  points_settled bigint,
  points_in_flight bigint,
  points_unsettled bigint,
  points_retiring bigint,
  point_ids uuid[]
)
LANGUAGE plpgsql
STABLE
SECURITY DEFINER
SET search_path = pg_catalog
AS $$
DECLARE
  v_user uuid := NULLIF(current_setting('humaux.user_id', true), '')::uuid;
  v_profile text;
BEGIN
  IF p_tenant_id IS DISTINCT FROM NULLIF(current_setting('humaux.tenant_id', true), '')::uuid THEN
    RAISE EXCEPTION 'tenant_context_mismatch' USING ERRCODE = '42501';
  END IF;
  IF p_secret_class IS NULL OR length(p_secret_class) = 0 THEN
    RAISE EXCEPTION 'invalid secret class' USING ERRCODE = '22023';
  END IF;
  -- ADR-0068 D-I: a missing row and a NULL hash both mean legacy only.
  SELECT cp.note_chunk_profile_hash INTO v_profile
    FROM projection.card_profile_policies cp
   WHERE cp.domain = p_domain AND cp.projection_kind = p_projection_kind
     AND cp.projection_version = p_projection_version;
  RETURN QUERY
  WITH tickets AS (
    SELECT me.memory_id, sl.stream_seq, sl.state
      FROM projection.stream_log sl
      JOIN ops.outbox ob ON ob.tenant_id = sl.tenant_id AND ob.commit_seq = sl.commit_seq
      JOIN private.memory_evidence me ON me.evidence_id = ob.evidence_id
     WHERE sl.tenant_id = p_tenant_id AND sl.scope_kind = p_scope_kind
       AND sl.scope_id = p_scope_id AND sl.domain = p_domain
       AND sl.projection_kind = p_projection_kind
       AND sl.projection_version = p_projection_version
       AND (p_stream_seqs IS NULL OR sl.stream_seq = ANY(p_stream_seqs))
       AND (p_memory_ids IS NULL OR me.memory_id = ANY(p_memory_ids))
  ), per_memory AS (
    SELECT t.memory_id,
           bool_or(t.state = 'TOMBSTONED') AS tomb,
           bool_or(t.state IN ('ISSUED', 'PROCESSING', 'WAITING_KEY', 'RETRY_WAIT')) AS in_flight,
           (array_agg(t.state ORDER BY t.stream_seq DESC))[1] AS latest
      FROM tickets t
     GROUP BY t.memory_id
  ), reached AS (
    SELECT pm.memory_id, pm.tomb, pm.in_flight, pm.latest,
           (m.status = 'active' AND m.superseded_by IS NULL) AS live,
           NOT EXISTS (
             SELECT 1 FROM private.memory_evidence pe
               JOIN private.evidence_objects eo
                 ON eo.evidence_id = pe.evidence_id AND eo.tenant_id = p_tenant_id
              WHERE pe.memory_id = m.memory_id AND pe.role = 'PRIMARY'
                AND eo.data_class = p_secret_class) AS indexable,
           -- ADR-0068 D-A: build_projection_plan's NoteChunksV1 predicate, in SQL.
           (v_profile IS NOT NULL
             AND mt.title IS NOT NULL
             AND mt.body IS NOT NULL
             AND m.memory_type = 'NOTE' AND m.status = 'active' AND m.superseded_by IS NULL
             -- The definer can see Event text the worker policy rejects. Match that policy
             -- before counting chunks, using the canonical string already resolved by the view.
             AND EXISTS (
               SELECT 1 FROM private.identity_note_materializations n
               JOIN private.evidence_objects e
                 ON e.tenant_id = n.tenant_id AND e.evidence_id = n.evidence_id
               JOIN private.memory_evidence l
                 ON l.memory_id = n.output_memory_id AND l.evidence_id = e.evidence_id AND l.role = 'PRIMARY'
               WHERE n.tenant_id = p_tenant_id AND n.output_memory_id = m.memory_id
                 AND e.payload_sha256 IS NOT NULL AND e.data_class <> 'SECRET_MATERIAL'
                 AND n.body_sha256 = sha256(convert_to(mt.body, 'UTF8')))
             AND NOT projection.note_legacy_capacity_holds(mt.title, mt.body))
             AS chunked,
           mt.title,
           mt.body
      FROM per_memory pm
      JOIN private.memory_records m
        ON m.memory_id = pm.memory_id AND m.tenant_id = p_tenant_id
      JOIN private.memory_text_v mt ON mt.tenant_id = m.tenant_id AND mt.memory_id = m.memory_id
     WHERE COALESCE(private.visibility_allowed(m.visibility_class, true,
             m.visibility_user_id = v_user,
             m.visibility_workspace_id = ANY (p_workspace_ids)
               AND EXISTS (SELECT 1 FROM control.workspace_memberships wm
                            WHERE wm.tenant_id = p_tenant_id
                              AND wm.workspace_id = m.visibility_workspace_id
                              AND wm.user_id = v_user
                              AND wm.state = 'ACTIVE')), false)
  ), slotted AS (
    SELECT r.memory_id, r.tomb, r.in_flight, r.latest, r.live, r.indexable, r.chunked, s.slots,
           CASE WHEN r.chunked THEN (
             SELECT count(DISTINCT p.chunk_ordinal)
               FROM projection.private_memory_points p
              WHERE p.tenant_id = p_tenant_id AND p.scope_kind = p_scope_kind AND p.scope_id = p_scope_id
                AND p.domain = p_domain AND p.projection_kind = p_projection_kind
                AND p.projection_version = p_projection_version AND p.memory_id = r.memory_id
                AND p.projection_live AND p.card_profile_hash = v_profile AND p.chunk_ordinal < s.slots)
           ELSE 1 END AS built,
           r.chunked AND EXISTS (
             SELECT 1 FROM projection.private_memory_points p
              WHERE p.tenant_id = p_tenant_id AND p.scope_kind = p_scope_kind AND p.scope_id = p_scope_id
                AND p.domain = p_domain AND p.projection_kind = p_projection_kind
                AND p.projection_version = p_projection_version AND p.memory_id = r.memory_id
                AND p.card_profile_hash = 'LegacyCardV1'
                -- the completion step retires the binding before it deletes the point and settles the ticket, so
                -- until the latest ticket is DONE a retired legacy binding may still be a visible point
                AND (p.projection_live OR r.in_flight OR r.latest IS DISTINCT FROM 'DONE')) AS retiring
      FROM reached r
      CROSS JOIN LATERAL (
        SELECT CASE WHEN r.chunked THEN projection.note_chunk_count(r.title, r.body)::bigint
                    ELSE 1::bigint END AS slots) s
  )
  SELECT COALESCE(sum(x.slots) FILTER (WHERE NOT x.tomb AND x.live AND x.indexable), 0)::bigint,
         COALESCE(sum(x.built) FILTER (WHERE NOT x.tomb AND x.live AND x.indexable AND NOT x.in_flight
                                        AND x.latest = 'DONE'), 0)::bigint,
         -- ADR-0062 D-M: a non-indexable memory never holds a point, so it is neither in flight nor slack.
         COALESCE(sum(x.slots) FILTER (WHERE NOT x.tomb AND x.in_flight AND x.indexable), 0)::bigint,
         -- ADR-0057 D-A: after FAILED/LOST/RETIRED_FAILED each slot holds 0 or 1 point (W5); slack, not settled,
         -- until a later ticket acts on the memory. ADR-0068 D-I: a CHUNKED Memory settled short adds its gap.
         (COALESCE(sum(x.slots) FILTER (WHERE NOT x.tomb AND NOT x.in_flight AND x.indexable
                                         AND x.latest IN ('FAILED', 'LOST', 'RETIRED_FAILED')), 0)
          + COALESCE(sum(x.slots - x.built) FILTER (WHERE x.chunked AND NOT x.tomb AND x.live AND x.indexable
                                                     AND NOT x.in_flight AND x.latest = 'DONE'), 0))::bigint,
         count(*) FILTER (WHERE x.retiring AND NOT x.tomb AND x.indexable),
         CASE WHEN p_memory_ids IS NOT NULL THEN ARRAY(
           SELECT p.point_id
             FROM projection.private_memory_points p
             JOIN reached r ON r.memory_id = p.memory_id
            WHERE p.tenant_id = p_tenant_id AND p.scope_kind = p_scope_kind AND p.scope_id = p_scope_id
              AND p.domain = p_domain AND p.projection_kind = p_projection_kind
              AND p.projection_version = p_projection_version
              AND NOT r.tomb AND r.indexable
            ORDER BY p.point_id) END
    FROM slotted x;
END;
$$;
