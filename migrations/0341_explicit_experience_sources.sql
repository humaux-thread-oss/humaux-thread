-- ADR-0096 / ADR-0141: re-read eligibility in the caller's snapshot before using source IDs.
CREATE FUNCTION private.explicit_experience_sources(
  p_tenant uuid, p_principal uuid, p_workspace uuid, p_task uuid, p_run uuid,
  p_fence bigint, p_declared_subjects uuid[], p_candidates uuid[]
) RETURNS TABLE (memory_id uuid, mask_source boolean)
LANGUAGE sql STABLE SECURITY DEFINER SET search_path = pg_catalog AS $$
  WITH RECURSIVE actor AS MATERIALIZED (
    SELECT u.user_id, u.security_epoch AS user_epoch, t.security_epoch AS tenant_epoch
    FROM control.users u
    JOIN control.memberships m ON m.user_id = u.user_id AND m.state = 'ACTIVE'
    JOIN control.tenants t ON t.tenant_id = m.tenant_id AND t.state = 'ACTIVE'
    JOIN control.workspace_memberships w ON w.tenant_id = t.tenant_id AND w.user_id = u.user_id
      AND w.workspace_id = p_workspace AND w.state = 'ACTIVE'
    WHERE p_tenant = NULLIF(current_setting('humaux.tenant_id', true), '')::uuid
      AND u.user_id = NULLIF(current_setting('humaux.user_id', true), '')::uuid
      AND t.tenant_id = p_tenant AND u.state = 'ACTIVE'
  ), authorized AS MATERIALIZED (
    SELECT a.user_id FROM actor a
    WHERE EXISTS (
      SELECT 1 FROM control.api_keys k
      WHERE k.api_key_id = p_principal AND k.tenant_id = p_tenant AND k.user_id = a.user_id
        AND (k.workspace_id IS NULL OR k.workspace_id = p_workspace)
        AND k.tenant_security_epoch = a.tenant_epoch AND k.user_security_epoch = a.user_epoch
        AND k.status IN ('ACTIVE', 'ROTATING') AND k.revoked_at IS NULL
        AND (k.expires_at IS NULL OR k.expires_at > statement_timestamp())
        AND 'context:read' = ANY(k.scopes)
    ) OR EXISTS (
      SELECT 1 FROM control.oauth_grants g
      WHERE g.grant_id = p_principal AND g.tenant_id = p_tenant AND g.user_id = a.user_id
        AND (g.workspace_id IS NULL OR g.workspace_id = p_workspace)
        AND g.tenant_epoch_snapshot = a.tenant_epoch AND g.user_epoch_snapshot = a.user_epoch
        AND g.status = 'ACTIVE' AND g.grant_max_expires_at > statement_timestamp()
        AND 'context:read' = ANY(g.scopes)
    )
  ), target AS MATERIALIZED (
    SELECT a.user_id, t.project_id, b.customer_subject_id
    FROM authorized a
    JOIN coord.tasks t ON t.tenant_id = p_tenant AND t.task_id = p_task
    JOIN coord.task_runs r ON (r.tenant_id, r.task_id) = (t.tenant_id, t.task_id)
    LEFT JOIN coord.task_customer_bindings b ON (b.tenant_id, b.task_id) = (t.tenant_id, t.task_id)
    LEFT JOIN LATERAL coord.customer_binding_identity(p_tenant, b.customer_subject_id) binding_identity
      ON b.task_id IS NOT NULL
    WHERE r.task_run_id = p_run AND r.lease_owner = p_principal
      AND r.finished_at IS NULL AND r.lease_expires_at > clock_timestamp()
      AND r.fencing_token = p_fence AND r.fencing_token = t.fencing_seq
      AND private.declared_project_visible(p_tenant, t.project_id, ARRAY[p_workspace])
      AND NOT EXISTS (SELECT 1 FROM coord.workspace_unfiled_projects u
                      WHERE u.tenant_id = p_tenant AND u.project_id = t.project_id)
      AND (
        (b.task_id IS NULL AND cardinality(p_declared_subjects) = 0)
        OR (b.confirmed_project_id = t.project_id AND b.binding_version = t.customer_binding_version
            AND cardinality(binding_identity.role_ids) > 0
            AND b.identity_subject_ids @> binding_identity.identity_ids
            AND b.identity_subject_ids <@ binding_identity.identity_ids
            AND b.customer_role_subject_ids @> binding_identity.role_ids
            AND b.customer_role_subject_ids <@ binding_identity.role_ids
            AND p_declared_subjects <@ binding_identity.identity_ids)
      )
  ), candidates AS MATERIALIZED (
    SELECT m.memory_id
    FROM private.memory_records m CROSS JOIN target
    WHERE m.tenant_id = p_tenant AND m.memory_id = ANY(p_candidates)
      AND m.memory_type IN ('PROCEDURE', 'LESSON', 'REFERENCE')
      AND m.status = 'active' AND m.superseded_by IS NULL AND m.archived_at IS NULL
  ), links AS MATERIALIZED (
    SELECT c.memory_id, p.project_id
    FROM candidates c CROSS JOIN private.continuity_projects p
    WHERE p.tenant_id = p_tenant
      AND private.memory_in_project(p_tenant, c.memory_id, p.project_id)
  ), requested AS (
    SELECT project_id FROM target UNION SELECT project_id FROM links
  ), serves AS MATERIALIZED (
    SELECT DISTINCT ON (r.relation_id) r.src_id, r.dst_id, r.valid
    FROM private.project_subject_relations r JOIN requested p ON p.project_id = r.src_id
    WHERE r.tenant_id = p_tenant AND r.relation_kind = 'SERVES'
    ORDER BY r.relation_id, r.revision DESC
  ), owns AS MATERIALIZED (
    SELECT DISTINCT ON (r.relation_id) r.src_id, r.dst_id, r.valid
    FROM private.subject_relations r
    WHERE r.tenant_id = p_tenant AND r.relation_kind = 'OWNED_BY'
      AND r.src_id IN (SELECT dst_id FROM serves)
    ORDER BY r.relation_id, r.revision DESC
  ), project_businesses AS (
    SELECT s.src_id AS project_id, (array_agg(DISTINCT b.subject_id))[1] AS business_id
    FROM serves s
    LEFT JOIN private.subjects root ON root.tenant_id = p_tenant AND root.subject_id = s.dst_id
      AND root.merged_into IS NULL
    LEFT JOIN owns o ON root.kind = 'BRAND' AND o.src_id = root.subject_id AND o.valid @> now()
    LEFT JOIN private.subjects b ON b.tenant_id = p_tenant AND b.kind = 'BUSINESS' AND b.merged_into IS NULL
      AND b.subject_id = CASE root.kind WHEN 'BUSINESS' THEN root.subject_id ELSE o.dst_id END
    WHERE s.valid @> now()
      AND private.declared_project_visible(p_tenant, s.src_id, ARRAY[p_workspace])
      AND NOT EXISTS (SELECT 1 FROM coord.workspace_unfiled_projects u
                      WHERE u.tenant_id = p_tenant AND u.project_id = s.src_id)
    GROUP BY s.src_id
    HAVING count(*) = count(b.subject_id) AND count(DISTINCT b.subject_id) = 1
  ), sourced AS MATERIALIZED (
    SELECT l.memory_id
    FROM links l
    CROSS JOIN target t
    JOIN project_businesses dst ON dst.project_id = t.project_id
    LEFT JOIN project_businesses src ON src.project_id = l.project_id
    LEFT JOIN private.cross_business_pair_policy pair ON pair.tenant_id = p_tenant
      AND pair.source_business_id = src.business_id AND pair.target_business_id = dst.business_id
    GROUP BY l.memory_id
    HAVING bool_or(l.project_id <> t.project_id)
      AND bool_and(src.business_id IS NOT NULL AND (
        src.business_id = dst.business_id OR pair.tenant_id IS NULL OR (
          NOT pair.opted_out AND EXISTS (
            SELECT 1 FROM control.sessions s WHERE s.session_id = pair.owner_session_id
              AND s.user_id = pair.owner_user_id AND s.created_at <= pair.decided_at
          )
        )
      ))
  ), identities(subject_id, head_id) AS (
    SELECT subject_id, subject_id FROM private.subjects
    WHERE tenant_id = p_tenant AND merged_into IS NULL AND EXISTS (SELECT 1 FROM sourced)
    UNION ALL
    SELECT s.subject_id, i.head_id FROM private.subjects s JOIN identities i ON s.merged_into = i.subject_id
    WHERE s.tenant_id = p_tenant
  ), customers AS MATERIALIZED (
    SELECT DISTINCT i.head_id
    FROM identities i JOIN private.subject_roles r USING (subject_id)
    WHERE r.tenant_id = p_tenant AND r.role = 'CUSTOMER'
  ), closure(root, is_memory, id) AS (
    SELECT memory_id, true, memory_id FROM sourced
    UNION
    SELECT c.root, parent.is_memory, parent.id
    FROM closure c
    CROSS JOIN LATERAL (
      SELECT false, me.evidence_id FROM private.memory_evidence me
      WHERE c.is_memory AND me.memory_id = c.id
      UNION ALL
      SELECT true, event.memory_id FROM ops.memory_lifecycle_events event
      WHERE c.is_memory AND event.tenant_id = p_tenant AND event.replacement_memory_id = c.id
        AND event.op = 'SUPERSEDE' AND event.reason_code = 'USER_CORRECTION'
      UNION ALL
      SELECT true, m.note_id FROM private.memory_records m
      WHERE c.is_memory AND m.tenant_id = p_tenant AND m.memory_id = c.id AND m.note_id <> c.id
      UNION ALL
      SELECT true, predecessor.memory_id FROM private.memory_records version
      JOIN private.memory_records predecessor ON predecessor.superseded_by = version.memory_id
        AND predecessor.tenant_id = p_tenant AND predecessor.note_id = version.note_id
      WHERE c.is_memory AND version.tenant_id = p_tenant AND version.memory_id = c.id
      UNION ALL
      SELECT false, edge.parent_evidence_id FROM private.evidence_edges edge
      WHERE NOT c.is_memory AND edge.child_evidence_id = c.id
      UNION ALL
      SELECT false, source.source_evidence_id
      FROM private.evidence_objects confirmed
      LEFT JOIN LATERAL (
        SELECT d.source_evidence_id FROM private.memory_evidence me
        JOIN private.distill_candidates d ON d.tenant_id = p_tenant AND d.confirmed_memory_id = me.memory_id
          AND d.state = 'CONFIRMED'
        WHERE me.evidence_id = confirmed.evidence_id AND me.role = 'PRIMARY'
      ) source ON true
      WHERE NOT c.is_memory AND confirmed.tenant_id = p_tenant
        AND confirmed.evidence_id = c.id AND confirmed.origin_class = 'UserConfirmed'
    ) parent(is_memory, id)
  ), closure_subjects AS (
    SELECT c.root, s.subject_id FROM closure c JOIN private.memory_subjects s ON s.memory_id = c.id
    WHERE c.is_memory AND s.tenant_id = p_tenant
    UNION
    SELECT c.root, s.subject_id FROM closure c JOIN private.evidence_subjects s ON s.evidence_id = c.id
    WHERE NOT c.is_memory AND s.tenant_id = p_tenant
    UNION
    SELECT l.memory_id, b.business_id FROM links l JOIN sourced USING (memory_id)
    JOIN project_businesses b USING (project_id)
  ), customer_scope AS (
    SELECT s.root,
           bool_and(i.head_id IS NOT NULL AND (customer.head_id IS NULL OR i.head_id IS NOT DISTINCT FROM t.customer_subject_id)) AS allowed,
           bool_or(customer.head_id IS NOT NULL) AS mask_source
    FROM closure_subjects s CROSS JOIN target t
    LEFT JOIN identities i USING (subject_id)
    LEFT JOIN customers customer ON customer.head_id = i.head_id
    GROUP BY s.root
  ), live_closure AS (
    SELECT c.root
    FROM closure c CROSS JOIN target t
    LEFT JOIN private.memory_records m ON c.is_memory AND m.tenant_id = p_tenant AND m.memory_id = c.id
    LEFT JOIN private.evidence_objects e ON NOT c.is_memory AND e.tenant_id = p_tenant AND e.evidence_id = c.id
    GROUP BY c.root
    HAVING bool_and((
      private.visibility_allowed(
        COALESCE(m.visibility_class, e.visibility_class), true,
        COALESCE(m.visibility_user_id, e.visibility_user_id) = t.user_id,
        COALESCE(m.visibility_workspace_id, e.visibility_workspace_id) = p_workspace
      ) AND CASE WHEN c.is_memory THEN
        m.memory_id IS NOT NULL AND m.status IN ('active', 'superseded')
        AND private.memory_subject_visibility_ok(p_tenant, c.id)
        AND EXISTS (SELECT 1 FROM private.memory_evidence me WHERE me.memory_id = c.id)
      ELSE
        e.payload_sha256 IS NOT NULL AND e.data_class <> 'SECRET_MATERIAL'
        AND NOT EXISTS (
          SELECT 1 FROM ops.outbox ob
          JOIN projection.stream_log sl ON (sl.tenant_id, sl.commit_seq) = (ob.tenant_id, ob.commit_seq)
          WHERE ob.tenant_id = p_tenant AND ob.evidence_id = c.id AND sl.state = 'TOMBSTONED'
        )
      END
    ) IS TRUE)
  )
  SELECT live.root, COALESCE(customer.mask_source, false)
  FROM live_closure live LEFT JOIN customer_scope customer USING (root)
  WHERE customer.allowed IS DISTINCT FROM false;
$$;

ALTER FUNCTION private.explicit_experience_sources(uuid,uuid,uuid,uuid,uuid,bigint,uuid[],uuid[])
  OWNER TO role_migration_owner;
REVOKE ALL ON FUNCTION private.explicit_experience_sources(uuid,uuid,uuid,uuid,uuid,bigint,uuid[],uuid[])
  FROM PUBLIC;
GRANT EXECUTE ON FUNCTION private.explicit_experience_sources(uuid,uuid,uuid,uuid,uuid,bigint,uuid[],uuid[])
  TO role_gateway;
