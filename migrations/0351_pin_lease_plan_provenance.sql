-- Preserve the actual version at issuance. Old grants and snapshots retain NULL provenance.
ALTER TABLE control.entitlement_grants
  ADD COLUMN bmo_plan_version_id uuid REFERENCES control.plan_versions (plan_version_id),
  ADD CHECK (bmo_plan_version_id IS NULL OR (source = 'PLAN' AND feature = 'mcp.billable_operations.per_period'));
ALTER TABLE control.entitlement_snapshots
  ADD COLUMN bmo_plan_version_id uuid REFERENCES control.plan_versions (plan_version_id);

CREATE OR REPLACE FUNCTION control.onboard_tenant(
  p_name text,
  p_owner_user uuid,
  p_workspace_name text,
  p_reasoning_domain_name text,
  p_plan_key text,
  p_plan_version integer,
  p_period_start timestamptz,
  p_period_end timestamptz,
  p_provider_id text,
  p_region text,
  p_tenant_tpm bigint,
  p_tenant_rpm bigint,
  p_families text[]
) RETURNS TABLE (tenant_id uuid, workspace_id uuid, reasoning_domain_id uuid, created boolean)
LANGUAGE plpgsql
VOLATILE
SECURITY DEFINER
SET search_path = pg_catalog
AS $$
#variable_conflict use_column
DECLARE
  v_period_key constant text := 'mcp.billable_operations.per_period';
  v_tenant uuid := uuidv7();
  v_inserted uuid;
  v_ws uuid;
  v_rd uuid;
  v_plan_version uuid;
  v_template jsonb;
BEGIN
  IF p_name IS NULL OR length(p_name) NOT BETWEEN 1 AND 128 OR p_owner_user IS NULL
     OR p_workspace_name IS NULL OR length(p_workspace_name) NOT BETWEEN 1 AND 128
     OR p_reasoning_domain_name IS NULL OR length(p_reasoning_domain_name) NOT BETWEEN 1 AND 128
     OR p_plan_key IS NULL OR length(p_plan_key) = 0 OR p_plan_version IS NULL OR p_plan_version <= 0
     OR p_period_start IS NULL OR p_period_end IS NULL OR p_period_end <= p_period_start
     OR p_provider_id IS NULL OR length(p_provider_id) = 0
     OR p_region IS NULL OR length(p_region) = 0
     OR p_tenant_tpm IS NULL OR p_tenant_tpm <= 0 OR p_tenant_rpm IS NULL OR p_tenant_rpm <= 0
     OR p_families IS NULL OR cardinality(p_families) = 0 OR cardinality(p_families) % 3 <> 0 THEN
    RAISE EXCEPTION 'invalid onboarding request' USING ERRCODE = '22023';
  END IF;
  IF NOT EXISTS (SELECT 1 FROM control.retrieval_provider_admission_limits l
                  WHERE l.provider_id = p_provider_id AND l.tenant_id IS NULL AND l.region IS NULL
                    AND l.purpose IS NULL AND l.effective_to IS NULL)
     OR NOT EXISTS (SELECT 1 FROM control.retrieval_provider_admission_limits l
                     WHERE l.provider_id = p_provider_id AND l.tenant_id IS NULL
                       AND l.region = p_region AND l.purpose IS NULL AND l.effective_to IS NULL) THEN
    RAISE EXCEPTION 'deployment_admission_missing' USING ERRCODE = '55000';
  END IF;
  IF NOT EXISTS (SELECT 1 FROM control.users u WHERE u.user_id = p_owner_user AND u.state = 'ACTIVE') THEN
    RAISE EXCEPTION 'owner_not_active' USING ERRCODE = '55000';
  END IF;

  PERFORM set_config('humaux.tenant_id', v_tenant::text, true);
  INSERT INTO control.tenants AS t (tenant_id, name, state, onboarding_name)
  VALUES (v_tenant, p_name, 'ACTIVE', p_name)
  ON CONFLICT (onboarding_name) DO NOTHING
  RETURNING t.tenant_id INTO v_inserted;

  IF v_inserted IS NULL THEN
    SELECT t.tenant_id INTO v_tenant FROM control.tenants t WHERE t.onboarding_name = p_name;
    PERFORM set_config('humaux.tenant_id', v_tenant::text, true);
    IF NOT EXISTS (SELECT 1 FROM control.memberships m
                    WHERE m.tenant_id = v_tenant AND m.user_id = p_owner_user
                      AND m.role = 'OWNER' AND m.state = 'ACTIVE') THEN
      RAISE EXCEPTION 'onboarding_name_taken' USING ERRCODE = '55000';
    END IF;
    SELECT w.workspace_id INTO v_ws FROM control.workspaces w
     WHERE w.tenant_id = v_tenant AND w.name = p_workspace_name AND w.lifecycle <> 'LEGACY';
    IF v_ws IS NULL THEN
      RAISE EXCEPTION 'workspace_name_mismatch' USING ERRCODE = '55000';
    END IF;
    SELECT d.reasoning_domain_id INTO v_rd FROM control.private_reasoning_domains d
     WHERE d.tenant_id = v_tenant AND d.name = p_reasoning_domain_name
     ORDER BY d.created_at LIMIT 1;
    RETURN QUERY SELECT v_tenant, v_ws, v_rd, false;
    RETURN;
  END IF;

  -- §71.1: a plan version is offered once published and until retired; a draft or a retired one is never granted.
  SELECT v.plan_version_id, v.entitlement_template INTO v_plan_version, v_template
    FROM control.plan_versions v JOIN control.plans p ON p.plan_id = v.plan_id
   WHERE p.plan_key = p_plan_key AND v.version = p_plan_version
     AND v.valid_from IS NOT NULL AND v.valid_from <= pg_catalog.clock_timestamp() AND v.retired_at IS NULL;
  IF NOT FOUND THEN
    RAISE EXCEPTION 'plan_version_not_offered' USING ERRCODE = '55000';
  END IF;
  -- The window issuer needs a per-period object it can read a limit and a period kind from.
  IF jsonb_typeof(v_template -> v_period_key) IS DISTINCT FROM 'object' THEN
    RAISE EXCEPTION 'plan_version_without_period_quota' USING ERRCODE = '55000';
  END IF;

  INSERT INTO control.memberships (tenant_id, user_id, role, state)
  VALUES (v_tenant, p_owner_user, 'OWNER', 'ACTIVE');
  INSERT INTO control.private_reasoning_domains AS d (tenant_id, name, owner_user_id, status)
  VALUES (v_tenant, p_reasoning_domain_name, p_owner_user, 'ACTIVE')
  RETURNING d.reasoning_domain_id INTO v_rd;
  -- §76: the plan is a set of PLAN grants and nothing else; the snapshot is the projector's to write.
  INSERT INTO control.entitlement_grants (tenant_id, source, source_ref_id, feature, value, valid_from, priority, bmo_plan_version_id)
  SELECT v_tenant, 'PLAN', v_plan_version, e.feature,
         CASE WHEN e.feature = v_period_key
              THEN e.value || jsonb_build_object(
                     'period_start', to_char(p_period_start AT TIME ZONE 'UTC', 'YYYY-MM-DD"T"HH24:MI:SS.MS"Z"'),
                     'period_end', to_char(p_period_end AT TIME ZONE 'UTC', 'YYYY-MM-DD"T"HH24:MI:SS.MS"Z"'))
              ELSE e.value END,
         pg_catalog.clock_timestamp(), 0, CASE WHEN e.feature = v_period_key THEN v_plan_version END
    FROM jsonb_each(v_template) AS e(feature, value);
  PERFORM control.ensure_admission_tier(p_provider_id, NULL, v_tenant, NULL, p_tenant_tpm, p_tenant_rpm);
  PERFORM control.ensure_admission_tier(p_provider_id, NULL, v_tenant, 'RETRIEVAL_EMBEDDING', p_tenant_tpm, p_tenant_rpm);
  PERFORM control.ensure_admission_tier(p_provider_id, NULL, v_tenant, 'RETRIEVAL_RERANK', p_tenant_tpm, p_tenant_rpm);
  SELECT o.workspace_id INTO v_ws
    FROM control.onboard_workspace(v_tenant, p_workspace_name, p_owner_user, p_families) o;
  RETURN QUERY SELECT v_tenant, v_ws, v_rd, true;
END;
$$;

CREATE OR REPLACE FUNCTION control.billing_apply_subscription(
  p_tenant uuid, p_provider text, p_event_id text, p_subscription_ref text,
  p_plan_version uuid, p_free_plan_version uuid, p_state text,
  p_period_start timestamptz, p_period_end timestamptz, p_observed_at timestamptz
) RETURNS boolean
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog AS $$
DECLARE
  v_id uuid;
  v_old text;
  v_now timestamptz;
  v_template jsonb;
  v_paid boolean;
  v_other_paid boolean;
  v_version uuid;
BEGIN
  IF p_tenant IS NULL OR p_tenant = '00000000-0000-0000-0000-000000000000'::uuid
     OR p_tenant IS DISTINCT FROM NULLIF(current_setting('humaux.tenant_id', true), '')::uuid THEN
    RAISE EXCEPTION 'invalid billing scope' USING ERRCODE = '42501';
  END IF;
  IF p_provider IS NULL OR p_event_id IS NULL OR length(p_event_id) = 0
     OR p_subscription_ref IS NULL OR length(p_subscription_ref) = 0
     OR p_state IS NULL OR p_period_start IS NULL OR p_period_end IS NULL
     OR NOT isfinite(p_period_start) OR NOT isfinite(p_period_end) OR p_period_end <= p_period_start
     OR p_observed_at IS NULL OR NOT isfinite(p_observed_at) THEN
    RAISE EXCEPTION 'invalid billing application' USING ERRCODE = '22023';
  END IF;
  -- §71.3: serialize a provider event before any projection mutation; the UNIQUE key also crosses tenant RLS.
  PERFORM pg_advisory_xact_lock(hashtextextended('billing-event:' || p_provider || ':' || p_event_id, 0));
  IF EXISTS (SELECT 1 FROM control.subscription_events
              WHERE source_provider = p_provider AND source_event_id = p_event_id) THEN
    RETURN false;
  END IF;
  -- §76 / 0267: grants, recompute and quota renewal share this transaction lock.
  PERFORM pg_advisory_xact_lock(hashtextextended('quota-window:' || p_tenant::text || ':mcp.billable_operations.per_period', 0));
  -- §71.3 / 0288: ledger facts outlast webhook resends; inbox supplies the subscription association.
  IF EXISTS (SELECT 1 FROM control.billing_payments p JOIN control.billing_inbox i
      ON i.provider = p.provider AND i.object_id = p.provider_txn_ref
      AND i.event_type = CASE p.kind WHEN 'REFUND' THEN 'refund.created' WHEN 'CHARGEBACK' THEN 'dispute.created' END
      WHERE p.tenant_id = p_tenant AND p.provider = p_provider AND p.kind IN ('REFUND','CHARGEBACK')
        AND p.period_start = p_period_start AND p.period_end = p_period_end
        AND coalesce(i.payload #>> '{object,subscription,id}',
          CASE WHEN jsonb_typeof(i.payload #> '{object,subscription}') = 'string' THEN i.payload #>> '{object,subscription}' END,
          i.payload #>> '{object,transaction,subscription,id}', i.payload #>> '{object,transaction,subscription}') = p_subscription_ref) THEN
    p_state := 'CANCELED';
  END IF;
  v_now := clock_timestamp();
  v_paid := p_state IN ('ACTIVE', 'CANCEL_AT_PERIOD_END') AND p_period_end > v_now;
  v_version := CASE WHEN v_paid THEN p_plan_version ELSE p_free_plan_version END;
  SELECT entitlement_template INTO v_template FROM control.plan_versions WHERE plan_version_id = v_version;
  IF NOT FOUND OR p_plan_version IS NULL THEN
    RAISE EXCEPTION 'missing plan version' USING ERRCODE = '22023';
  END IF;
  SELECT subscription_id, state INTO v_id, v_old FROM control.subscriptions
    WHERE provider = p_provider AND provider_subscription_ref = p_subscription_ref FOR UPDATE;
  INSERT INTO control.subscriptions AS s
    (tenant_id, provider, provider_subscription_ref, plan_version_id, state, current_period_start, current_period_end)
  VALUES (p_tenant, p_provider, p_subscription_ref, p_plan_version, p_state, p_period_start, p_period_end)
  ON CONFLICT (provider, provider_subscription_ref) DO UPDATE
    SET plan_version_id = EXCLUDED.plan_version_id, state = EXCLUDED.state,
        current_period_start = EXCLUDED.current_period_start, current_period_end = EXCLUDED.current_period_end,
        updated_at = v_now
    WHERE s.tenant_id = p_tenant
  RETURNING subscription_id INTO v_id;
  IF v_id IS NULL THEN
    RAISE EXCEPTION 'subscription tenant mismatch' USING ERRCODE = '42501';
  END IF;
  INSERT INTO control.subscription_events
    (tenant_id, subscription_id, from_state, to_state, source_provider, source_event_id, observed_at)
  VALUES (p_tenant, v_id, v_old, p_state, p_provider, p_event_id, p_observed_at);
  -- §71.3 / §76: only this tenant's subscription IDs own PLAN grants; retire all legacy pointers.
  SELECT EXISTS (SELECT 1 FROM control.subscriptions WHERE tenant_id = p_tenant AND subscription_id <> v_id
    AND state IN ('ACTIVE', 'CANCEL_AT_PERIOD_END') AND current_period_end > v_now) INTO v_other_paid;
  UPDATE control.entitlement_grants SET revoked_at = v_now,
      valid_until = CASE WHEN valid_from < v_now AND (valid_until IS NULL OR valid_until > v_now)
                         THEN v_now ELSE valid_until END
    WHERE tenant_id = p_tenant AND source = 'PLAN' AND revoked_at IS NULL
      AND (source_ref_id = v_id OR (NOT v_other_paid AND NOT EXISTS (SELECT 1 FROM control.subscriptions s
        WHERE s.tenant_id = p_tenant AND s.subscription_id = source_ref_id)));
  INSERT INTO control.entitlement_grants
    (tenant_id, source, source_ref_id, feature, value, valid_from, valid_until, priority, bmo_plan_version_id)
  SELECT p_tenant, 'PLAN', v_id, e.key,
    CASE WHEN e.key = 'mcp.billable_operations.per_period' THEN e.value || jsonb_build_object(
      'period_start', to_char(p_period_start AT TIME ZONE 'UTC', 'YYYY-MM-DD"T"HH24:MI:SS.MS"Z"'),
      'period_end', to_char(p_period_end AT TIME ZONE 'UTC', 'YYYY-MM-DD"T"HH24:MI:SS.MS"Z"')) ELSE e.value END,
    v_now, CASE WHEN v_paid THEN p_period_end ELSE NULL END, 0,
    CASE WHEN e.key = 'mcp.billable_operations.per_period' THEN v_version END
    FROM jsonb_each(v_template) e WHERE v_paid OR NOT v_other_paid;
  RETURN true;
END;
$$;

CREATE OR REPLACE FUNCTION control.write_entitlement_snapshot(
  p_tenant_id uuid,
  p_effective jsonb,
  p_source_grant_ids uuid[],
  p_computed_at timestamptz
) RETURNS boolean
LANGUAGE plpgsql
VOLATILE
SECURITY DEFINER
SET search_path = pg_catalog
AS $$
DECLARE
  v_lock_key constant text := 'mcp.billable_operations.per_period';
  v_old jsonb;
  v_meter_plan uuid;
BEGIN
  IF p_tenant_id IS NULL OR p_tenant_id = '00000000-0000-0000-0000-000000000000'::uuid
     OR p_tenant_id IS DISTINCT FROM NULLIF(pg_catalog.current_setting('humaux.tenant_id', true), '')::uuid THEN
    RAISE EXCEPTION 'invalid entitlement scope' USING ERRCODE = '42501';
  END IF;
  IF p_effective IS NULL OR pg_catalog.jsonb_typeof(p_effective) IS DISTINCT FROM 'object'
     OR p_source_grant_ids IS NULL OR p_computed_at IS NULL OR NOT pg_catalog.isfinite(p_computed_at) THEN
    RAISE EXCEPTION 'invalid entitlement snapshot' USING ERRCODE = '22023';
  END IF;
  PERFORM pg_catalog.pg_advisory_xact_lock(
    pg_catalog.hashtextextended('quota-window:' || p_tenant_id::text || ':' || v_lock_key, 0));

  SELECT CASE WHEN count(*) = 1 THEN (array_agg(g.bmo_plan_version_id))[1] END
    INTO v_meter_plan
    FROM control.entitlement_grants g
   WHERE g.tenant_id = p_tenant_id AND g.grant_id = ANY(p_source_grant_ids)
     AND g.source = 'PLAN' AND g.feature = v_lock_key
     -- The projector carries the issued period forward independently of the selected grant.
     AND (g.value - ARRAY['period_start', 'period_end']) =
         ((p_effective -> v_lock_key) - ARRAY['period_start', 'period_end'])
     AND g.revoked_at IS NULL
     AND g.valid_from <= p_computed_at AND (g.valid_until IS NULL OR g.valid_until > p_computed_at);

  SELECT s.effective INTO v_old FROM control.entitlement_snapshots s WHERE s.tenant_id = p_tenant_id FOR UPDATE;
  IF NOT FOUND THEN
    INSERT INTO control.entitlement_snapshots (tenant_id, effective, source_grant_ids, computed_at, bmo_plan_version_id)
    VALUES (p_tenant_id, p_effective, p_source_grant_ids, p_computed_at, v_meter_plan);
    RETURN true;
  END IF;
  IF v_old IS NOT DISTINCT FROM p_effective THEN
    UPDATE control.entitlement_snapshots s
       SET source_grant_ids = p_source_grant_ids, bmo_plan_version_id = v_meter_plan
     WHERE s.tenant_id = p_tenant_id
       AND (s.source_grant_ids, s.bmo_plan_version_id) IS DISTINCT FROM (p_source_grant_ids, v_meter_plan);
    RETURN false;
  END IF;
  UPDATE control.entitlement_snapshots s
     SET effective = p_effective, source_grant_ids = p_source_grant_ids, computed_at = p_computed_at,
         bmo_plan_version_id = v_meter_plan
   WHERE s.tenant_id = p_tenant_id;
  RETURN true;
END;
$$;

-- The gateway sees only the projection for an already-issued active BMO window.
CREATE FUNCTION control.pin_lease_plan(p_tenant uuid)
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
       AND w.window_start <= v_now AND w.window_end > v_now;
END;
$$;

CREATE FUNCTION control.route_pin_charge(p_tenant uuid, p_operation_id uuid, p_plan uuid, p_window timestamptz)
RETURNS boolean
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog AS $$
BEGIN
  PERFORM control.assert_quota_lease_scope(p_tenant);
  -- Share the reservation path's lock while a pin can enter either ledger.
  PERFORM pg_advisory_xact_lock(hashtextextended('quota-request:' || p_tenant || ':' || p_operation_id, 0));
  IF EXISTS (SELECT FROM ops.usage_journal j WHERE j.tenant_id = p_tenant AND j.operation_id = p_operation_id) THEN
    RAISE EXCEPTION 'pin operation already journaled' USING ERRCODE = '40001';
  END IF;
  IF p_plan IS NULL OR EXISTS (SELECT FROM control.usage_reservations r
      WHERE r.tenant_id = p_tenant AND r.request_id = p_operation_id)
    OR EXISTS (SELECT FROM control.recovered_usage_keys k
      WHERE k.tenant_id = p_tenant AND k.request_id = p_operation_id) THEN
    RETURN false;
  END IF;
  IF NOT EXISTS (SELECT FROM control.pin_lease_plan(p_tenant) s
      WHERE s.plan_version_id = p_plan AND s.window_start = p_window) THEN
    RAISE EXCEPTION 'pin plan or window changed' USING ERRCODE = '40001';
  END IF;
  RETURN true;
END;
$$;

ALTER FUNCTION control.pin_lease_plan(uuid) OWNER TO role_migration_owner;
ALTER FUNCTION control.route_pin_charge(uuid,uuid,uuid,timestamptz) OWNER TO role_migration_owner;
REVOKE ALL ON FUNCTION control.pin_lease_plan(uuid), control.route_pin_charge(uuid,uuid,uuid,timestamptz) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION control.pin_lease_plan(uuid), control.route_pin_charge(uuid,uuid,uuid,timestamptz) TO role_gateway;

-- A pre-cutover binary can still enter the old reservation path with an original request key.
CREATE FUNCTION control.reject_legacy_pin_after_journal() RETURNS trigger
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog AS $$
BEGIN
  IF EXISTS (SELECT FROM ops.usage_journal j
      WHERE j.tenant_id = NEW.tenant_id AND j.operation_id = NEW.request_id) THEN
    RAISE EXCEPTION 'pin operation already journaled' USING ERRCODE = '40001';
  END IF;
  RETURN NEW;
END;
$$;
ALTER FUNCTION control.reject_legacy_pin_after_journal() OWNER TO role_migration_owner;
REVOKE ALL ON FUNCTION control.reject_legacy_pin_after_journal() FROM PUBLIC;
CREATE TRIGGER reject_legacy_pin_after_journal BEFORE INSERT ON control.usage_reservations
FOR EACH ROW WHEN (NEW.operation = 'memory.pin')
EXECUTE FUNCTION control.reject_legacy_pin_after_journal();
