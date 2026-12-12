-- §31 / ADR-0060 D-H: keep the 0208 role, refusals, binding history and receipt.
-- Only bind names a domain and purpose. Health alone can be shared by several routes.
CREATE OR REPLACE FUNCTION control.bind_reasoning_domain(
  p_tenant uuid, p_reasoning_domain_id uuid, p_purpose text, p_profile_id uuid,
  p_profile_version bigint
) RETURNS TABLE (binding_id uuid, binding_version bigint, route_policy_id uuid,
                 closed_binding_version bigint, disposition text)
LANGUAGE plpgsql
VOLATILE
SECURITY DEFINER
SET search_path = pg_catalog
AS $$
#variable_conflict use_column
DECLARE
  v_domain record;
  v_profile record;
  v_current record;
  v_policy uuid;
  v_binding uuid;
  v_version bigint := 1;
BEGIN
  IF p_tenant IS NULL OR p_reasoning_domain_id IS NULL OR p_profile_id IS NULL
     OR p_profile_version IS NULL OR p_purpose IS NULL THEN
    RAISE EXCEPTION 'invalid bind request' USING ERRCODE = '22023';
  END IF;
  IF p_tenant IS DISTINCT FROM NULLIF(current_setting('humaux.tenant_id', true), '')::uuid THEN
    RAISE EXCEPTION 'tenant_context_mismatch' USING ERRCODE = '42501';
  END IF;
  IF p_purpose NOT IN ('PRIVATE_DISTILL_TEXT', 'PRIVATE_CONSOLIDATE') THEN
    RAISE EXCEPTION 'purpose_not_bindable' USING ERRCODE = '55000';
  END IF;
  SELECT d.owner_user_id, d.status INTO v_domain
    FROM control.private_reasoning_domains d
   WHERE d.tenant_id = p_tenant AND d.reasoning_domain_id = p_reasoning_domain_id;
  IF NOT FOUND THEN
    RAISE EXCEPTION 'domain_not_found' USING ERRCODE = '55000';
  END IF;
  IF v_domain.status <> 'ACTIVE' THEN
    RAISE EXCEPTION 'domain_not_active' USING ERRCODE = '55000';
  END IF;
  SELECT p.owner_user_id, p.enabled, p.capabilities INTO v_profile
    FROM control.reasoning_profiles p
   WHERE p.tenant_id = p_tenant AND p.profile_id = p_profile_id
     AND p.profile_version = p_profile_version;
  IF NOT FOUND THEN
    RAISE EXCEPTION 'profile_not_found' USING ERRCODE = '55000';
  END IF;
  IF v_domain.owner_user_id IS DISTINCT FROM v_profile.owner_user_id THEN
    RAISE EXCEPTION 'owner_mismatch' USING ERRCODE = '55000';
  END IF;
  IF NOT v_profile.enabled THEN
    RAISE EXCEPTION 'profile_disabled' USING ERRCODE = '55000';
  END IF;
  -- ADR-0060 D-C: every derived purpose parses a structured answer.
  IF NOT 'STRUCTURED_OUTPUT' = ANY (v_profile.capabilities) THEN
    RAISE EXCEPTION 'profile_lacks_structured_output' USING ERRCODE = '55000';
  END IF;
  PERFORM pg_advisory_xact_lock(hashtextextended('reasoning_bind:' || p_reasoning_domain_id::text
                                                 || ':' || p_purpose, 0));

  SELECT b.binding_id, b.binding_version, b.route_policy_id, b.route_policy_version INTO v_current
    FROM control.reasoning_route_bindings b
   WHERE b.tenant_id = p_tenant AND b.reasoning_domain_id = p_reasoning_domain_id
     AND b.purpose = p_purpose AND b.effective_to IS NULL
   FOR UPDATE;
  IF FOUND AND EXISTS (
       SELECT 1 FROM control.reasoning_route_policies pol
        WHERE pol.tenant_id = p_tenant AND pol.route_policy_id = v_current.route_policy_id
          AND pol.policy_version = v_current.route_policy_version
          AND pol.lifecycle_state = 'SERVING' AND pol.effective_to IS NULL)
     AND (SELECT count(*) = 1 AND bool_and(c.profile_id = p_profile_id
                                           AND c.profile_version = p_profile_version)
            FROM control.reasoning_route_candidates c
           WHERE c.tenant_id = p_tenant AND c.route_policy_id = v_current.route_policy_id
             AND c.route_policy_version = v_current.route_policy_version) THEN
    v_binding := v_current.binding_id;
    v_version := v_current.binding_version;
    RETURN QUERY SELECT v_binding, v_version, v_current.route_policy_id,
                        NULL::bigint, 'existing'::text;
  ELSE
    INSERT INTO control.reasoning_route_policies AS pol (tenant_id, policy_owner_user_id, purpose)
    VALUES (p_tenant, v_domain.owner_user_id, p_purpose)
    RETURNING pol.route_policy_id INTO v_policy;
    INSERT INTO control.reasoning_route_candidates
      (tenant_id, route_policy_id, route_policy_version, profile_id, profile_version, priority)
    VALUES (p_tenant, v_policy, 1, p_profile_id, p_profile_version, 0);
    UPDATE control.reasoning_route_policies pol SET lifecycle_state = 'SHADOW'
     WHERE pol.route_policy_id = v_policy AND pol.policy_version = 1;
    UPDATE control.reasoning_route_policies pol SET lifecycle_state = 'SERVING'
     WHERE pol.route_policy_id = v_policy AND pol.policy_version = 1;

    IF v_current.binding_id IS NOT NULL THEN
      UPDATE control.reasoning_route_bindings b SET effective_to = clock_timestamp()
       WHERE b.binding_id = v_current.binding_id AND b.binding_version = v_current.binding_version;
      v_binding := v_current.binding_id;
      v_version := v_current.binding_version + 1;
    END IF;
    INSERT INTO control.reasoning_route_bindings AS b
      (binding_id, binding_version, tenant_id, reasoning_domain_id, purpose, route_policy_id,
       route_policy_version, effective_from)
    VALUES (coalesce(v_binding, uuidv7()), v_version, p_tenant, p_reasoning_domain_id, p_purpose,
            v_policy, 1, clock_timestamp())
    RETURNING b.binding_id INTO v_binding;

    RETURN QUERY SELECT v_binding, v_version, v_policy, v_current.binding_version,
                        CASE WHEN v_current.binding_id IS NULL THEN 'created' ELSE 'rebound' END;
  END IF;

  -- RETURN QUERY above queues the receipt. Recovery commits with the binding and its audit.
  IF p_purpose = 'PRIVATE_CONSOLIDATE' THEN
    UPDATE ops.jobs j
       SET status = 'PENDING', next_retry_at = clock_timestamp()
      FROM control.resolve_user_reasoning_admission(
             v_binding, v_version, p_reasoning_domain_id, p_purpose) AS route
      JOIN ops.reasoning_provider_health_observations ph
        ON ph.tenant_id = route.tenant_id AND ph.observation_id = route.provider_health_observation_id
      JOIN ops.reasoning_account_health_observations ah
        ON ah.tenant_id = route.tenant_id AND ah.observation_id = route.account_health_observation_id
     WHERE route.tenant_id = p_tenant
       AND route.profile_id = p_profile_id AND route.profile_version = p_profile_version
       AND ph.source_kind = 'OPERATOR_ATTEST' AND ah.source_kind = 'OPERATOR_ATTEST'
       AND ph.observed_at = ah.observed_at
       AND ph.observed_at > j.next_retry_at
       AND j.tenant_id = p_tenant AND j.job_type = 'DERIVED_CONSOLIDATE'
       AND j.payload ->> 'reasoning_domain_id' = p_reasoning_domain_id::text
       AND j.status = 'WAITING_KEY';
  END IF;
END;
$$;
