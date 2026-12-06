-- §11.5.1: Distill scheduling and claimed work share the domain owner's automation policy.
ALTER TABLE ops.outbox ADD COLUMN distill_schedule_result text
  CHECK (distill_schedule_result IS NULL OR
         (event_type = 'EVIDENCE_ACCEPTED' AND distill_schedule_result = 'SKIP_DISABLED'));

CREATE FUNCTION control.distill_policy_disabled(p_domain uuid, p_include_route_policy boolean)
RETURNS boolean
LANGUAGE plpgsql
STABLE
SECURITY DEFINER
SET search_path = pg_catalog
SET humaux.user_id = ''
AS $$
DECLARE
  v_tenant uuid := NULLIF(current_setting('humaux.tenant_id', true), '')::uuid;
  v_owner uuid;
BEGIN
  SELECT d.owner_user_id INTO v_owner
  FROM control.private_reasoning_domains d
  WHERE d.tenant_id = v_tenant AND d.reasoning_domain_id = p_domain;
  IF v_owner IS NULL THEN
    RETURN NULL;
  END IF;
  PERFORM set_config('humaux.user_id', v_owner::text, true);
  IF EXISTS (
    SELECT 1 FROM control.memory_automation_policies p
    WHERE p.tenant_id = v_tenant AND p.user_id = v_owner AND NOT p.auto_distill_enabled
  ) THEN
    RETURN true;
  END IF;
  IF NOT p_include_route_policy THEN
    RETURN false;
  END IF;

  -- ADR-0060: distinguish a configured route that is administratively off from a missing key or stale health.
  RETURN EXISTS (
    SELECT 1 FROM control.current_reasoning_route_binding(p_domain, 'PRIVATE_DISTILL_TEXT') current_binding
    JOIN control.reasoning_route_bindings b
      ON b.tenant_id = v_tenant AND (b.binding_id, b.binding_version) =
         (current_binding.binding_id, current_binding.binding_version)
    JOIN control.reasoning_route_policies policy
      ON (policy.tenant_id, policy.route_policy_id, policy.policy_version) =
         (b.tenant_id, b.route_policy_id, b.route_policy_version)
    LEFT JOIN control.reasoning_route_candidates candidate
      ON (candidate.tenant_id, candidate.route_policy_id, candidate.route_policy_version) =
         (policy.tenant_id, policy.route_policy_id, policy.policy_version)
    LEFT JOIN control.reasoning_profiles profile
      ON (profile.tenant_id, profile.profile_id, profile.profile_version) =
         (candidate.tenant_id, candidate.profile_id, candidate.profile_version)
    WHERE policy.lifecycle_state <> 'SERVING'
       OR policy.effective_from > statement_timestamp()
       OR policy.effective_to <= statement_timestamp()
       OR NOT candidate.enabled OR NOT profile.enabled
  );
END;
$$;

ALTER FUNCTION control.distill_policy_disabled(uuid, boolean) OWNER TO role_migration_owner;
REVOKE ALL ON FUNCTION control.distill_policy_disabled(uuid, boolean)
  FROM PUBLIC, role_gateway, role_private_worker, role_consolidation_worker, role_public_worker,
       role_retrieval_worker, role_batch_issuer, role_maintenance, role_admin;
GRANT EXECUTE ON FUNCTION control.distill_policy_disabled(uuid, boolean) TO role_private_worker;

CREATE FUNCTION ops.settle_disabled_distill_outbox() RETURNS trigger
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = pg_catalog
AS $$
DECLARE v_domain uuid;
BEGIN
  IF NEW.tenant_id IS DISTINCT FROM NULLIF(current_setting('humaux.tenant_id', true), '')::uuid THEN
    RETURN NEW;
  END IF;
  SELECT e.reasoning_domain_id INTO v_domain FROM private.evidence_objects e
  WHERE e.tenant_id = NEW.tenant_id AND e.evidence_id = NEW.evidence_id;
  IF control.distill_policy_disabled(v_domain, true) IS TRUE THEN
    NEW.status := 'DONE';
    NEW.processed_at := clock_timestamp();
    NEW.distill_schedule_result := 'SKIP_DISABLED';
  END IF;
  RETURN NEW;
END;
$$;

ALTER FUNCTION ops.settle_disabled_distill_outbox() OWNER TO role_migration_owner;
REVOKE ALL ON FUNCTION ops.settle_disabled_distill_outbox()
  FROM PUBLIC, role_gateway, role_private_worker, role_consolidation_worker, role_public_worker,
       role_retrieval_worker, role_batch_issuer, role_maintenance, role_admin;

-- PostgreSQL runs the identity-note BEFORE trigger first by name (ADR-0067).
CREATE TRIGGER policy_distill_outbox_settled
  BEFORE INSERT ON ops.outbox FOR EACH ROW
  WHEN (NEW.event_type = 'EVIDENCE_ACCEPTED' AND NEW.status = 'PENDING')
  EXECUTE FUNCTION ops.settle_disabled_distill_outbox();

CREATE OR REPLACE FUNCTION ops.enqueue_derived_distill_work()
RETURNS trigger
LANGUAGE plpgsql
VOLATILE
AS $$
DECLARE domain_id uuid;
BEGIN
  IF NEW.evidence_id IS NULL OR NEW.distill_schedule_result = 'SKIP_DISABLED' THEN
    RETURN NULL;
  END IF;
  IF EXISTS (SELECT 1 FROM private.identity_note_materializations c
              WHERE c.tenant_id = NEW.tenant_id AND c.evidence_id = NEW.evidence_id) THEN
    RETURN NULL;
  END IF;
  SELECT e.reasoning_domain_id INTO domain_id
  FROM private.evidence_objects e
  WHERE e.evidence_id = NEW.evidence_id AND e.tenant_id = NEW.tenant_id;
  IF domain_id IS NULL THEN
    RETURN NULL;
  END IF;
  INSERT INTO ops.jobs (tenant_id, job_type, status, next_retry_at, idempotency_key, payload)
  VALUES (NEW.tenant_id, 'DERIVED_DISTILL', 'PENDING', clock_timestamp(),
          'derived-work:DERIVED_DISTILL:' || NEW.evidence_id::text,
          jsonb_build_object('schema_version', 1,
                             'reasoning_domain_id', domain_id::text,
                             'evidence_id', NEW.evidence_id::text))
  ON CONFLICT (idempotency_key) DO NOTHING;
  RETURN NULL;
END;
$$;
