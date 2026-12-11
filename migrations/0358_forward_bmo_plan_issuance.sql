CREATE TABLE control.bmo_forward_approvals (
  approval_id uuid PRIMARY KEY,
  tenant_id uuid NOT NULL REFERENCES control.tenants (tenant_id),
  plan_version_id uuid NOT NULL REFERENCES control.plan_versions (plan_version_id),
  window_start timestamptz NOT NULL,
  window_end timestamptz NOT NULL,
  approved_at timestamptz NOT NULL,
  consumed_at timestamptz,
  CHECK (isfinite(window_start) AND isfinite(window_end)
     AND window_start <= approved_at AND approved_at < window_end
     AND (consumed_at IS NULL OR (approved_at <= consumed_at AND consumed_at < window_end)))
);

COMMENT ON TABLE control.bmo_forward_approvals IS
  'Commercial owner approval for one already-issued BMO window. approval_id identifies its audit event and, when consumed, its PLAN grant.';

ALTER TABLE control.bmo_forward_approvals OWNER TO role_migration_owner;
ALTER TABLE control.bmo_forward_approvals ENABLE ROW LEVEL SECURITY;
ALTER TABLE control.bmo_forward_approvals FORCE ROW LEVEL SECURITY;
REVOKE ALL ON control.bmo_forward_approvals FROM PUBLIC, role_gateway, role_private_worker,
  role_consolidation_worker, role_public_worker, role_retrieval_worker, role_maintenance, role_admin, role_batch_issuer, role_health_reader;
CREATE POLICY bmo_forward_approvals_owner_scope ON control.bmo_forward_approvals TO role_migration_owner
  USING (tenant_id = NULLIF(current_setting('humaux.tenant_id', true), '')::uuid)
  WITH CHECK (tenant_id = NULLIF(current_setting('humaux.tenant_id', true), '')::uuid);

ALTER TABLE control.entitlement_grants
  ADD COLUMN bmo_forward_approval_id uuid REFERENCES control.bmo_forward_approvals (approval_id),
  ADD CHECK (bmo_forward_approval_id IS NULL OR bmo_forward_approval_id = grant_id);
ALTER TABLE control.entitlement_snapshots
  ADD COLUMN bmo_forward_approval_id uuid REFERENCES control.bmo_forward_approvals (approval_id);

CREATE FUNCTION control.project_forward_bmo_approval()
RETURNS trigger LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog AS $$
BEGIN
  SELECT g.bmo_forward_approval_id INTO NEW.bmo_forward_approval_id
  FROM control.entitlement_grants g
  WHERE g.tenant_id = NEW.tenant_id AND g.grant_id = ANY(NEW.source_grant_ids)
    AND g.bmo_forward_approval_id IS NOT NULL AND g.bmo_plan_version_id = NEW.bmo_plan_version_id;
  RETURN NEW;
END;
$$;

CREATE TRIGGER project_forward_bmo_approval
BEFORE INSERT OR UPDATE OF source_grant_ids, bmo_plan_version_id ON control.entitlement_snapshots
FOR EACH ROW EXECUTE FUNCTION control.project_forward_bmo_approval();

CREATE FUNCTION control.assert_forward_bmo_window(
  p_tenant uuid, p_start timestamptz, p_end timestamptz, p_now timestamptz
) RETURNS void LANGUAGE plpgsql SET search_path = pg_catalog AS $$
BEGIN
  IF NOT coalesce((
    SELECT count(*) = 1 AND bool_and((w.window_start, w.window_end) = (p_start, p_end))
    FROM control.quota_windows w
    WHERE w.tenant_id = p_tenant AND w.entitlement_key = 'mcp.billable_operations.per_period'
      AND w.window_start <= p_now AND w.window_end > p_now
  ), false) THEN
    RAISE EXCEPTION 'forward plan requires one exact active BMO window' USING ERRCODE = '55000';
  END IF;
END;
$$;

CREATE FUNCTION control.approve_forward_bmo_plan(
  p_tenant uuid, p_approval uuid, p_plan_key text, p_version integer,
  p_start timestamptz, p_end timestamptz, p_actor text, p_ticket text,
  p_reason text, p_trace text, p_step_up text
) RETURNS boolean LANGUAGE plpgsql SET search_path = pg_catalog AS $$
DECLARE
  v_key constant text := 'mcp.billable_operations.per_period';
  v_plan control.plan_versions;
  v_existing control.bmo_forward_approvals;
  v_now timestamptz;
BEGIN
  PERFORM control.assert_quota_lease_scope(p_tenant);
  IF p_approval IS NULL OR p_approval = '00000000-0000-0000-0000-000000000000'::uuid
     OR EXISTS (SELECT FROM unnest(ARRAY[p_actor, p_ticket, p_reason, p_trace, p_step_up]) AS a(field)
                 WHERE nullif(btrim(a.field), '') IS NULL) THEN
    RAISE EXCEPTION 'approval identity and owner audit fields required' USING ERRCODE = '22023';
  END IF;
  PERFORM pg_advisory_xact_lock(hashtextextended('quota-window:' || p_tenant || ':' || v_key, 0));

  SELECT pv.* INTO v_plan FROM control.plan_versions pv
  JOIN control.plans p ON p.plan_id = pv.plan_id
  WHERE p.plan_key = p_plan_key AND pv.version = p_version
  FOR SHARE OF pv;
  IF NOT FOUND THEN
    RAISE EXCEPTION 'unknown approved plan version' USING ERRCODE = '55000';
  END IF;

  SELECT * INTO v_existing FROM control.bmo_forward_approvals WHERE approval_id = p_approval;
  IF FOUND THEN
    IF (v_existing.plan_version_id, v_existing.window_start, v_existing.window_end)
       IS DISTINCT FROM (v_plan.plan_version_id, p_start, p_end) THEN
      RAISE EXCEPTION 'approval identity already binds a different plan or window' USING ERRCODE = '23505';
    END IF;
    RETURN false;
  END IF;

  v_now := clock_timestamp();
  PERFORM control.assert_forward_bmo_window(p_tenant, p_start, p_end, v_now);
  IF v_plan.valid_from IS NULL OR v_plan.valid_from > v_now
     OR v_plan.retired_at <= v_now OR NOT (v_plan.entitlement_template ? v_key) THEN
    RAISE EXCEPTION 'approved plan is not a published, active BMO version' USING ERRCODE = '55000';
  END IF;

  INSERT INTO control.bmo_forward_approvals
    (approval_id, tenant_id, plan_version_id, window_start, window_end, approved_at)
  VALUES (p_approval, p_tenant, v_plan.plan_version_id, p_start, p_end, v_now);
  PERFORM control.audit_event_insert(
    p_approval, v_now, p_tenant, 'ADMIN', p_actor, 'APPROVE_FORWARD_BMO_PLAN',
    'bmo_forward_approval', p_approval::text, 'SUCCESS', p_ticket, p_trace, NULL, '',
    ARRAY['onboarding'], NULL, NULL,
    jsonb_build_object('reason', p_reason, 'ticket', p_ticket, 'step_up_auth_context', p_step_up,
      'plan_version_id', v_plan.plan_version_id, 'window_start', p_start, 'window_end', p_end,
      'approved_at', v_now));
  RETURN true;
END;
$$;

CREATE FUNCTION control.consume_forward_bmo_plan(p_tenant uuid, p_approval uuid)
RETURNS boolean LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog AS $$
DECLARE
  v_key constant text := 'mcp.billable_operations.per_period';
  v_approval control.bmo_forward_approvals;
  v_plan control.plan_versions;
  v_priority integer;
  v_policy jsonb;
  v_now timestamptz;
BEGIN
  PERFORM control.assert_quota_lease_scope(p_tenant);
  PERFORM pg_advisory_xact_lock(hashtextextended('quota-window:' || p_tenant || ':' || v_key, 0));
  SELECT * INTO v_approval FROM control.bmo_forward_approvals
    WHERE approval_id = p_approval AND tenant_id = p_tenant;
  IF NOT FOUND THEN
    RAISE EXCEPTION 'forward plan approval not found for tenant' USING ERRCODE = '55000';
  END IF;
  IF v_approval.consumed_at IS NOT NULL THEN RETURN false; END IF;

  SELECT * INTO STRICT v_plan FROM control.plan_versions
    WHERE plan_version_id = v_approval.plan_version_id FOR SHARE;
  v_now := clock_timestamp();
  PERFORM control.assert_forward_bmo_window(p_tenant, v_approval.window_start, v_approval.window_end, v_now);
  IF v_plan.valid_from IS NULL OR v_plan.valid_from > v_now OR v_plan.retired_at <= v_now THEN
    RAISE EXCEPTION 'approved plan is no longer active' USING ERRCODE = '55000';
  END IF;

  BEGIN
    SELECT s.effective -> v_key, g.priority INTO STRICT v_policy, v_priority
    FROM control.entitlement_snapshots s
    JOIN control.entitlement_grants g ON g.tenant_id = s.tenant_id AND g.grant_id = ANY(s.source_grant_ids)
    WHERE s.tenant_id = p_tenant AND s.bmo_plan_version_id IS NULL
      AND (s.successor_from IS NULL OR s.successor_from > v_now)
      AND (s.effective -> v_key ->> 'period_start')::timestamptz = v_approval.window_start
      AND (s.effective -> v_key ->> 'period_end')::timestamptz = v_approval.window_end
      AND g.source = 'PLAN' AND g.feature = v_key AND g.bmo_plan_version_id IS NULL
      AND g.revoked_at IS NULL AND g.valid_from < v_now
      AND (g.valid_until IS NULL OR g.valid_until > v_now);
  EXCEPTION WHEN no_data_found OR too_many_rows THEN
    RAISE EXCEPTION 'forward plan requires one unproven active PLAN source' USING ERRCODE = '55000';
  END;
  -- The approved version supplies provenance; policy equality prevents changing the issued terms.
  IF (v_plan.entitlement_template -> v_key) IS DISTINCT FROM (v_policy - ARRAY['period_start', 'period_end']) THEN
    RAISE EXCEPTION 'approved plan would change the issued BMO policy' USING ERRCODE = '55000';
  END IF;

  INSERT INTO control.entitlement_grants
    (grant_id, tenant_id, source, source_ref_id, feature, value, valid_from, valid_until, priority,
     bmo_plan_version_id, bmo_forward_approval_id)
  VALUES (p_approval, p_tenant, 'PLAN', p_approval, v_key, v_policy, v_now, v_approval.window_end,
    v_priority, v_approval.plan_version_id, p_approval);
  UPDATE control.bmo_forward_approvals SET consumed_at = v_now WHERE approval_id = p_approval;
  RETURN true;
END;
$$;

-- The callable SQL door cannot commit a grant early or leave a partial issuance.
CREATE FUNCTION control.require_forward_bmo_projection()
RETURNS trigger LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog AS $$
BEGIN
  RETURN NULL; -- Mutation: allow a grant without its projection.
  IF NOT EXISTS (
    SELECT FROM control.entitlement_snapshots s
    WHERE s.tenant_id = NEW.tenant_id AND s.bmo_plan_version_id = NEW.plan_version_id
      AND s.bmo_forward_approval_id = NEW.approval_id AND NEW.approval_id = ANY(s.source_grant_ids)
      AND (s.effective -> 'mcp.billable_operations.per_period' ->> 'period_start')::timestamptz = NEW.window_start
      AND (s.effective -> 'mcp.billable_operations.per_period' ->> 'period_end')::timestamptz = NEW.window_end
  ) THEN
    RAISE EXCEPTION 'forward PLAN and projection must commit together' USING ERRCODE = '23514';
  END IF;
  RETURN NULL;
END;
$$;

CREATE CONSTRAINT TRIGGER require_forward_bmo_projection
AFTER UPDATE ON control.bmo_forward_approvals DEFERRABLE INITIALLY DEFERRED
FOR EACH ROW WHEN (OLD.consumed_at IS NULL AND NEW.consumed_at IS NOT NULL)
EXECUTE FUNCTION control.require_forward_bmo_projection();

CREATE OR REPLACE FUNCTION control.pin_lease_plan(p_tenant uuid)
RETURNS TABLE (plan_version_id uuid, window_start timestamptz, window_end timestamptz)
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog AS $$
DECLARE v_now timestamptz;
BEGIN
  PERFORM control.assert_quota_lease_scope(p_tenant);
  v_now := clock_timestamp();
  RETURN QUERY
    SELECT s.bmo_plan_version_id, w.window_start, w.window_end
      FROM control.entitlement_snapshots s
      CROSS JOIN LATERAL (
        SELECT (CASE WHEN s.successor_from <= v_now THEN s.successor ELSE s.effective END)
               -> 'mcp.billable_operations.per_period' AS value
      ) b
      JOIN control.quota_windows w
        ON w.tenant_id = s.tenant_id
       AND w.entitlement_key = 'mcp.billable_operations.per_period'
       AND w.window_start = (b.value ->> 'period_start')::timestamptz
       AND w.window_end = (b.value ->> 'period_end')::timestamptz
     WHERE s.tenant_id = p_tenant AND s.bmo_plan_version_id IS NOT NULL
       AND w.window_start <= v_now AND w.window_end > v_now
       -- 0245 can advance the quota window before the projector runs again.
       AND (s.bmo_forward_approval_id IS NULL OR EXISTS (SELECT FROM control.bmo_forward_approvals a
          WHERE a.tenant_id = s.tenant_id AND a.approval_id = s.bmo_forward_approval_id
            AND a.consumed_at IS NOT NULL
            AND (a.plan_version_id, a.window_start, a.window_end)
                = (s.bmo_plan_version_id, w.window_start, w.window_end)));
END;
$$;

ALTER FUNCTION control.project_forward_bmo_approval() OWNER TO role_migration_owner;
ALTER FUNCTION control.assert_forward_bmo_window(uuid,timestamptz,timestamptz,timestamptz)
  OWNER TO role_migration_owner;
ALTER FUNCTION control.approve_forward_bmo_plan(uuid,uuid,text,integer,timestamptz,timestamptz,text,text,text,text,text)
  OWNER TO role_migration_owner;
ALTER FUNCTION control.consume_forward_bmo_plan(uuid,uuid) OWNER TO role_migration_owner;
ALTER FUNCTION control.require_forward_bmo_projection() OWNER TO role_migration_owner;
REVOKE ALL ON FUNCTION control.project_forward_bmo_approval(),
  control.assert_forward_bmo_window(uuid,timestamptz,timestamptz,timestamptz),
  control.approve_forward_bmo_plan(uuid,uuid,text,integer,timestamptz,timestamptz,text,text,text,text,text),
  control.consume_forward_bmo_plan(uuid,uuid), control.require_forward_bmo_projection() FROM PUBLIC;
GRANT EXECUTE ON FUNCTION control.consume_forward_bmo_plan(uuid,uuid) TO role_maintenance;
