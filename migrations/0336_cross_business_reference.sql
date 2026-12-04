-- ADR-0096: a missing pair defaults to allowed only after an authoritative read.
CREATE TABLE private.cross_business_pair_policy (
  tenant_id uuid NOT NULL REFERENCES control.tenants(tenant_id) ON DELETE CASCADE,
  source_business_id uuid NOT NULL,
  target_business_id uuid NOT NULL,
  opted_out boolean NOT NULL,
  owner_user_id uuid NOT NULL,
  owner_session_id uuid NOT NULL,
  decided_at timestamptz NOT NULL,
  PRIMARY KEY (tenant_id, source_business_id, target_business_id),
  CHECK (source_business_id <> target_business_id),
  FOREIGN KEY (tenant_id, source_business_id) REFERENCES private.subjects(tenant_id, subject_id) ON DELETE CASCADE,
  FOREIGN KEY (tenant_id, target_business_id) REFERENCES private.subjects(tenant_id, subject_id) ON DELETE CASCADE
);
ALTER TABLE private.cross_business_pair_policy OWNER TO role_migration_owner;
ALTER TABLE private.cross_business_pair_policy ENABLE ROW LEVEL SECURITY;
ALTER TABLE private.cross_business_pair_policy FORCE ROW LEVEL SECURITY;
CREATE POLICY tenant_isolation ON private.cross_business_pair_policy
  USING (tenant_id = NULLIF(current_setting('humaux.tenant_id', true), '')::uuid)
  WITH CHECK (tenant_id = NULLIF(current_setting('humaux.tenant_id', true), '')::uuid);
REVOKE ALL ON private.cross_business_pair_policy FROM PUBLIC, role_gateway, role_private_worker,
  role_consolidation_worker, role_public_worker, role_retrieval_worker, role_batch_issuer,
  role_maintenance, role_admin, role_health_reader;

CREATE FUNCTION private.set_cross_business_pair_policy(
  p_tenant uuid, p_user uuid, p_session uuid, p_secret text, p_idle_seconds integer,
  p_source uuid, p_target uuid, p_opted_out boolean
) RETURNS void LANGUAGE plpgsql SECURITY DEFINER
SET search_path = pg_catalog
SET humaux.tenant_id = ''
AS $$
BEGIN
  PERFORM set_config('humaux.tenant_id', p_tenant::text, true);
  IF p_secret IS NULL OR p_secret !~ '^[0-9a-f]{64}$'
     OR p_idle_seconds IS NULL OR p_idle_seconds <= 0 THEN
    RAISE EXCEPTION 'owner session required' USING ERRCODE = '42501';
  END IF;

  PERFORM 1 FROM control.sessions s
    JOIN control.users u ON u.user_id = s.user_id
    JOIN control.memberships m ON m.user_id = u.user_id AND m.tenant_id = p_tenant
    JOIN control.tenants t ON t.tenant_id = m.tenant_id
    WHERE s.session_id = p_session AND s.user_id = p_user
      AND s.token_hash = sha256(decode(p_secret, 'hex')) AND s.session_epoch = u.security_epoch
      AND s.revoked_at IS NULL AND s.expires_at > clock_timestamp()
      AND s.last_seen_at > clock_timestamp() - make_interval(secs => p_idle_seconds)
      AND t.state = 'ACTIVE' AND u.state = 'ACTIVE' AND m.state = 'ACTIVE' AND m.role = 'OWNER'
    FOR SHARE OF s, u, m, t;
  IF NOT FOUND THEN
    RAISE EXCEPTION 'owner session required' USING ERRCODE = '42501';
  END IF;
  IF p_source IS NULL OR p_target IS NULL OR p_source = p_target OR p_opted_out IS NULL
     OR 2 <> (SELECT count(*) FROM private.subjects WHERE tenant_id = p_tenant
              AND subject_id IN (p_source, p_target) AND kind = 'BUSINESS' AND merged_into IS NULL) THEN
    RAISE EXCEPTION 'invalid business pair' USING ERRCODE = '22023';
  END IF;
  INSERT INTO private.cross_business_pair_policy
    (tenant_id, source_business_id, target_business_id, opted_out, owner_user_id, owner_session_id, decided_at)
    VALUES (p_tenant, p_source, p_target, p_opted_out, p_user, p_session, clock_timestamp())
    ON CONFLICT (tenant_id, source_business_id, target_business_id) DO UPDATE
    SET opted_out = EXCLUDED.opted_out, owner_user_id = EXCLUDED.owner_user_id,
        owner_session_id = EXCLUDED.owner_session_id, decided_at = clock_timestamp();
END;
$$;

CREATE FUNCTION private.cross_business_reference_sources(
  p_tenant uuid, p_principal uuid, p_workspace uuid, p_target_project uuid,
  p_candidates uuid[], p_legacy uuid[], p_customer_scoped boolean
) RETURNS TABLE (memory_id uuid, business_name text)
LANGUAGE sql STABLE SECURITY DEFINER SET search_path = pg_catalog AS $$
  WITH actor AS MATERIALIZED (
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
    SELECT 1 FROM actor a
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
  ), candidates AS MATERIALIZED (
    SELECT m.memory_id FROM private.memory_records m CROSS JOIN authorized
    WHERE m.tenant_id = p_tenant AND m.memory_id = ANY(p_candidates) AND m.memory_type = 'PROCEDURE'
  ), projects AS MATERIALIZED (
    SELECT p.project_id, p.workspace_id, p.lifecycle_state,
           c.value AS channel_key
    FROM private.continuity_projects p
    LEFT JOIN private.project_facets c ON c.tenant_id = p.tenant_id AND c.project_id = p.project_id
      AND c.kind = 'CHANNEL'
    WHERE p.tenant_id = p_tenant AND EXISTS (SELECT 1 FROM candidates)
  ), links AS MATERIALIZED (
    SELECT c.memory_id, p.project_id FROM candidates c CROSS JOIN projects p
    WHERE private.memory_in_project(p_tenant, c.memory_id, p.project_id)
  ), requested AS (
    SELECT p_target_project AS project_id UNION SELECT project_id FROM links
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
  ), resolved AS (
    SELECT s.src_id AS project_id, b.subject_id AS business_id, b.display_name
    FROM serves s
    LEFT JOIN private.subjects root ON root.tenant_id = p_tenant AND root.subject_id = s.dst_id
      AND root.merged_into IS NULL
    LEFT JOIN owns o ON root.kind = 'BRAND' AND o.src_id = root.subject_id AND o.valid @> now()
    LEFT JOIN private.subjects b ON b.tenant_id = p_tenant AND b.kind = 'BUSINESS' AND b.merged_into IS NULL
      AND b.subject_id = CASE root.kind WHEN 'BUSINESS' THEN root.subject_id ELSE o.dst_id END
    WHERE s.valid @> now()
  ), project_businesses AS (
    SELECT r.project_id, (array_agg(DISTINCT r.business_id))[1] AS business_id,
           min(r.display_name) AS business_name, p.channel_key
    FROM resolved r JOIN projects p USING (project_id)
    WHERE p.workspace_id = p_workspace AND p.lifecycle_state = 'ACTIVE' AND p.channel_key IS NOT NULL
      AND NOT EXISTS (SELECT 1 FROM coord.workspace_unfiled_projects u
                      WHERE u.tenant_id = p_tenant AND u.project_id = p.project_id)
    GROUP BY r.project_id, p.channel_key
    HAVING count(*) = count(r.business_id) AND count(DISTINCT r.business_id) = 1
  ), sources AS (
    SELECT l.memory_id, (array_agg(DISTINCT b.business_id))[1] AS business_id,
           min(b.business_name) AS business_name, min(b.channel_key) AS channel_key
    FROM links l LEFT JOIN project_businesses b USING (project_id)
    GROUP BY l.memory_id
    HAVING count(*) = count(b.business_id) AND count(DISTINCT b.business_id) = 1
      AND count(DISTINCT b.channel_key) = 1
  )
  SELECT src.memory_id, src.business_name
  FROM sources src
  JOIN project_businesses dst ON dst.project_id = p_target_project
  LEFT JOIN private.cross_business_pair_policy pair ON pair.tenant_id = p_tenant
    AND pair.source_business_id = src.business_id AND pair.target_business_id = dst.business_id
  WHERE src.business_id <> dst.business_id AND src.channel_key = dst.channel_key
    AND NULLIF(btrim(src.business_name), '') IS NOT NULL
    AND NOT EXISTS (SELECT 1 FROM private.subject_roles r WHERE r.tenant_id = p_tenant
                    AND r.subject_id = src.business_id AND r.role = 'CUSTOMER')
    AND (NOT p_customer_scoped OR NOT EXISTS (
      SELECT 1 FROM links l
      WHERE l.memory_id = src.memory_id AND NOT EXISTS (
        SELECT 1 FROM private.project_ancestors(p_tenant, l.project_id, ARRAY[p_workspace]) a
        JOIN private.project_ancestors(p_tenant, dst.project_id, ARRAY[p_workspace]) b USING (project_id)
      )
    ))
    AND (pair.tenant_id IS NULL OR (
      NOT pair.opted_out AND EXISTS (
        SELECT 1 FROM control.sessions s WHERE s.session_id = pair.owner_session_id
        AND s.user_id = pair.owner_user_id AND s.created_at <= pair.decided_at
      )
    ))
    AND (src.memory_id = ANY(p_legacy) OR EXISTS (
      SELECT 1 FROM private.memory_applicability ap
      JOIN private.evidence_objects e ON e.tenant_id = ap.tenant_id AND e.evidence_id = ap.decision_evidence_id
      WHERE ap.tenant_id = p_tenant AND ap.memory_id = src.memory_id AND ap.status = 'APPROVED'
        AND (ap.scope = 'UNIVERSAL' OR (ap.scope = 'CHANNEL_GENERIC' AND ap.channel_key = dst.channel_key))
        AND ap.qualifiers = '{"implementation_languages":[],"exclusions":[]}'::jsonb
        AND e.data_class <> 'SECRET_MATERIAL'
        AND private.visibility_allowed(e.visibility_class, true,
          e.visibility_user_id = NULLIF(current_setting('humaux.user_id', true), '')::uuid,
          e.visibility_workspace_id = p_workspace)
        AND NOT EXISTS (
          SELECT 1 FROM private.evidence_subjects es WHERE es.tenant_id = p_tenant AND es.evidence_id = e.evidence_id
        )
    ));
$$;

ALTER FUNCTION private.set_cross_business_pair_policy(uuid,uuid,uuid,text,integer,uuid,uuid,boolean)
  OWNER TO role_migration_owner;
ALTER FUNCTION private.cross_business_reference_sources(uuid,uuid,uuid,uuid,uuid[],uuid[],boolean)
  OWNER TO role_migration_owner;
REVOKE ALL ON FUNCTION private.set_cross_business_pair_policy(uuid,uuid,uuid,text,integer,uuid,uuid,boolean)
  FROM PUBLIC;
REVOKE ALL ON FUNCTION private.cross_business_reference_sources(uuid,uuid,uuid,uuid,uuid[],uuid[],boolean)
  FROM PUBLIC;
GRANT EXECUTE ON FUNCTION private.set_cross_business_pair_policy(uuid,uuid,uuid,text,integer,uuid,uuid,boolean)
  TO role_gateway;
GRANT EXECUTE ON FUNCTION private.cross_business_reference_sources(uuid,uuid,uuid,uuid,uuid[],uuid[],boolean)
  TO role_gateway;
