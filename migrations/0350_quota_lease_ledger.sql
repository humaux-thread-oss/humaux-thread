CREATE TABLE control.quota_leases (
  lease_id uuid PRIMARY KEY,
  tenant_id uuid NOT NULL,
  entitlement_key text NOT NULL,
  window_start timestamptz NOT NULL,
  kind text NOT NULL DEFAULT 'PERIOD' CHECK (kind IN ('PERIOD', 'BATCH')),
  gateway_boot_id uuid NOT NULL,
  plan_version_id uuid NOT NULL REFERENCES control.plan_versions (plan_version_id),
  fence_generation bigint NOT NULL DEFAULT 1 CHECK (fence_generation > 0),
  granted_slots integer NOT NULL CHECK (granted_slots > 0),
  expires_at timestamptz NOT NULL,
  state text NOT NULL DEFAULT 'ACTIVE' CHECK (state IN ('ACTIVE', 'SEALED', 'SETTLED')),
  settled_count integer,
  CHECK (expires_at > window_start),
  CHECK ((state = 'SETTLED') = (settled_count IS NOT NULL)),
  CHECK (settled_count BETWEEN 0 AND granted_slots),
  UNIQUE (tenant_id, lease_id, window_start),
  FOREIGN KEY (tenant_id, entitlement_key, window_start)
    REFERENCES control.quota_windows (tenant_id, entitlement_key, window_start)
);
CREATE INDEX quota_leases_reap ON control.quota_leases (tenant_id, expires_at)
  WHERE state <> 'SETTLED';
ALTER TABLE control.quota_leases OWNER TO role_migration_owner;
ALTER TABLE control.quota_leases ENABLE ROW LEVEL SECURITY;
ALTER TABLE control.quota_leases FORCE ROW LEVEL SECURITY;
CREATE POLICY quota_leases_owner_tenant ON control.quota_leases TO role_migration_owner
  USING (tenant_id = NULLIF(current_setting('humaux.tenant_id', true), '')::uuid)
  WITH CHECK (tenant_id = NULLIF(current_setting('humaux.tenant_id', true), '')::uuid);

CREATE TABLE ops.usage_journal (
  event_id uuid NOT NULL DEFAULT uuidv7(),
  tenant_id uuid NOT NULL,
  lease_id uuid NOT NULL,
  window_start timestamptz NOT NULL,
  slot integer NOT NULL CHECK (slot >= 0),
  operation_id uuid NOT NULL,
  operation text NOT NULL,
  charge_class text NOT NULL CHECK (charge_class = 'ORDINARY'),
  principal_id uuid NOT NULL,
  authorization_epoch bigint NOT NULL CHECK (authorization_epoch >= 0),
  request_fingerprint text NOT NULL,
  occurred_at timestamptz NOT NULL,
  PRIMARY KEY (tenant_id, operation_id, occurred_at),
  UNIQUE (event_id, occurred_at),
  FOREIGN KEY (tenant_id, lease_id, window_start)
    REFERENCES control.quota_leases (tenant_id, lease_id, window_start)
) PARTITION BY RANGE (occurred_at);
ALTER TABLE ops.usage_journal OWNER TO role_migration_owner;
ALTER TABLE ops.usage_journal ENABLE ROW LEVEL SECURITY;
ALTER TABLE ops.usage_journal FORCE ROW LEVEL SECURITY;
REVOKE ALL ON control.quota_leases, ops.usage_journal FROM PUBLIC,
  role_gateway, role_private_worker, role_consolidation_worker, role_public_worker,
  role_retrieval_worker, role_maintenance, role_batch_issuer, role_admin, role_health_reader;
CREATE POLICY usage_journal_owner_tenant ON ops.usage_journal TO role_migration_owner
  USING (tenant_id = NULLIF(current_setting('humaux.tenant_id', true), '')::uuid)
  WITH CHECK (tenant_id = NULLIF(current_setting('humaux.tenant_id', true), '')::uuid);

ALTER TABLE control.partition_registry DROP CONSTRAINT partition_registry_table_key;
ALTER TABLE control.partition_registry ADD CONSTRAINT partition_registry_table_key
  CHECK (table_key IN ('MODEL_CALL_LEDGER', 'STAGE_RUNS', 'MESSAGES', 'MAINTENANCE_RECEIPTS',
                       'EVENTS', 'AUDIT_EVENTS', 'RETRIEVAL_QUERY_LOG', 'USAGE_JOURNAL'));

CREATE OR REPLACE FUNCTION control.partition_parent(p_table_key text, OUT parent regclass, OUT key_column name)
LANGUAGE plpgsql STABLE SET search_path = pg_catalog AS $$
DECLARE v_rel text;
BEGIN
  SELECT m.rel, m.key INTO v_rel, key_column
    FROM (VALUES ('STAGE_RUNS', 'ops.stage_runs', 'started_at'),
                 ('MESSAGES', 'private.messages', 'created_at'),
                 ('MAINTENANCE_RECEIPTS', 'ops.maintenance_receipts', 'ran_at'),
                 ('EVENTS', 'private.events', 'recorded_at'),
                 ('AUDIT_EVENTS', 'control.audit_events', 'occurred_at'),
                 ('MODEL_CALL_LEDGER', 'ops.model_call_ledger', 'called_at'),
                 ('RETRIEVAL_QUERY_LOG', 'ops.retrieval_query_log', 'called_at'),
                 ('USAGE_JOURNAL', 'ops.usage_journal', 'occurred_at')) m(table_key, rel, key)
   WHERE m.table_key = p_table_key;
  IF v_rel IS NULL THEN
    RAISE EXCEPTION 'partition: unknown table_key %', p_table_key USING ERRCODE = '22023';
  END IF;
  parent := to_regclass(v_rel);
  IF NOT EXISTS (
       SELECT 1 FROM pg_partitioned_table pt JOIN pg_attribute a ON a.attrelid = pt.partrelid
        WHERE pt.partrelid = parent AND pt.partstrat = 'r' AND pt.partnatts = 1
          AND a.attnum = pt.partattrs[0] AND a.attname = key_column) THEN
    RAISE EXCEPTION 'partition: % is not range-partitioned on % (ADR-0063 D-A)', v_rel, key_column
      USING ERRCODE = '55000';
  END IF;
END;
$$;

-- M04-6 owns retention. Bootstrap only the current UTC day and its successor; ADR-0063 forbids DEFAULT.
CREATE FUNCTION control.ensure_usage_journal_days() RETURNS void
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog AS $$
DECLARE
  v_today date := (clock_timestamp() AT TIME ZONE 'UTC')::date;
  v_day date;
  v_name text;
BEGIN
  FOR v_offset IN 0..1 LOOP
    v_day := v_today + v_offset;
    v_name := 'usage_journal_p' || to_char(v_day,'YYYYMMDD');
    IF to_regclass(format('ops.%I',v_name)) IS NOT NULL THEN CONTINUE; END IF;
    PERFORM pg_advisory_xact_lock(hashtextextended('usage-journal-day:' || v_name, 0));
    IF to_regclass(format('ops.%I',v_name)) IS NULL THEN
      EXECUTE format(
        'CREATE TABLE ops.%I PARTITION OF ops.usage_journal FOR VALUES FROM (%L) TO (%L)',
        v_name, to_char(v_day,'YYYY-MM-DD') || ' 00:00:00+00',
        to_char(v_day+1,'YYYY-MM-DD') || ' 00:00:00+00'
      );
      EXECUTE format('CREATE UNIQUE INDEX ON ops.%I (tenant_id, operation_id)', v_name);
      EXECUTE format('CREATE UNIQUE INDEX ON ops.%I (lease_id, slot)', v_name);
      PERFORM control.partition_adopt_leaf('USAGE_JOURNAL', to_regclass(format('ops.%I',v_name)));
    END IF;
  END LOOP;
END;
$$;
ALTER FUNCTION control.ensure_usage_journal_days() OWNER TO role_migration_owner;
REVOKE ALL ON FUNCTION control.ensure_usage_journal_days() FROM PUBLIC;
SELECT control.ensure_usage_journal_days();

CREATE FUNCTION control.assert_quota_lease_scope(p_tenant uuid) RETURNS void
LANGUAGE plpgsql SET search_path = pg_catalog AS $$
BEGIN
  IF p_tenant IS NULL OR p_tenant = '00000000-0000-0000-0000-000000000000'::uuid
     OR p_tenant IS DISTINCT FROM NULLIF(current_setting('humaux.tenant_id', true), '')::uuid THEN
    RAISE EXCEPTION 'invalid quota lease scope' USING ERRCODE = '42501';
  END IF;
  IF current_setting('transaction_isolation') <> 'read committed' THEN
    RAISE EXCEPTION 'quota leases require read committed' USING ERRCODE = '22023';
  END IF;
END;
$$;

CREATE FUNCTION control.claim_quota_lease(
  p_tenant uuid, p_lease uuid, p_boot uuid, p_ttl_ms integer, p_plan_version uuid
) RETURNS SETOF control.quota_leases LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog AS $$
DECLARE
  v_key constant text := 'mcp.billable_operations.per_period';
  v_window control.quota_windows;
  v_lease control.quota_leases;
  v_block integer;
  v_now timestamptz;
BEGIN
  PERFORM control.assert_quota_lease_scope(p_tenant);
  IF p_lease IS NULL OR p_lease = '00000000-0000-0000-0000-000000000000'::uuid
     OR p_boot IS NULL OR p_boot = '00000000-0000-0000-0000-000000000000'::uuid
     OR p_ttl_ms IS NULL OR p_ttl_ms <= 0
     OR p_plan_version IS NULL THEN
    RAISE EXCEPTION 'invalid quota lease claim' USING ERRCODE = '22023';
  END IF;
  PERFORM pg_advisory_xact_lock(hashtextextended('quota-lease-claim:' || p_lease, 0));
  SELECT * INTO v_lease FROM control.quota_leases WHERE tenant_id=p_tenant AND lease_id=p_lease;
  IF FOUND THEN
    IF v_lease.gateway_boot_id <> p_boot OR v_lease.plan_version_id <> p_plan_version
       OR v_lease.kind <> 'PERIOD' OR v_lease.state <> 'ACTIVE'
       OR v_lease.expires_at <= clock_timestamp() THEN
      RAISE EXCEPTION 'quota lease claim is no longer active' USING ERRCODE = '40001';
    END IF;
    RETURN NEXT v_lease;
    RETURN;
  END IF;

  -- Plan data sizes the block; only the issued immutable window authorizes capacity.
  SELECT lease_block INTO v_block FROM control.plan_versions
    WHERE plan_version_id=p_plan_version AND valid_from <= clock_timestamp();
  IF NOT FOUND THEN RETURN; END IF;
  PERFORM pg_advisory_xact_lock(hashtextextended('quota-window:' || p_tenant || ':' || v_key, 0));
  PERFORM 1 FROM control.entitlement_snapshots
    WHERE tenant_id=p_tenant AND effective ? v_key FOR SHARE;
  IF NOT FOUND THEN RETURN; END IF;
  v_now := clock_timestamp();
  BEGIN
    SELECT * INTO STRICT v_window FROM control.quota_windows
      WHERE tenant_id=p_tenant AND entitlement_key=v_key
        AND window_start<=v_now AND window_end>v_now FOR UPDATE;
  EXCEPTION WHEN no_data_found THEN
    RETURN;
  WHEN too_many_rows THEN
    RAISE EXCEPTION 'overlapping quota lease windows' USING ERRCODE = '40001';
  END;
  v_now := clock_timestamp();
  v_block := least(v_block, v_window.hard_limit - v_window.reserved - v_window.consumed);
  IF v_block <= 0 OR v_window.window_end <= v_now THEN RETURN; END IF;

  UPDATE control.quota_windows SET reserved=reserved+v_block
    WHERE tenant_id=p_tenant AND entitlement_key=v_key AND window_start=v_window.window_start;
  INSERT INTO control.quota_leases
    (lease_id, tenant_id, entitlement_key, window_start, gateway_boot_id, plan_version_id, granted_slots, expires_at)
    VALUES (p_lease,p_tenant,v_key,v_window.window_start,p_boot,p_plan_version,v_block,
            least(v_window.window_end,v_now+p_ttl_ms*interval '1 millisecond'))
    RETURNING * INTO v_lease;
  RETURN NEXT v_lease;
END;
$$;

CREATE FUNCTION control.spend_quota_lease(
  p_tenant uuid, p_lease uuid, p_boot uuid, p_fence bigint, p_window timestamptz,
  p_slot integer, p_operation_id uuid, p_operation text, p_principal uuid, p_epoch bigint,
  p_fingerprint text
) RETURNS TABLE(event_id uuid, inserted boolean)
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog AS $$
DECLARE
  v_lease control.quota_leases;
  v_existing ops.usage_journal;
  v_operation_lock bigint;
  v_slot_lock bigint;
  v_now timestamptz;
BEGIN
  PERFORM control.assert_quota_lease_scope(p_tenant);
  IF p_lease IS NULL OR p_boot IS NULL OR p_fence IS NULL OR p_fence <= 0
     OR p_window IS NULL OR NOT isfinite(p_window) OR p_slot IS NULL OR p_slot < 0
     OR p_operation_id IS NULL OR p_operation_id = '00000000-0000-0000-0000-000000000000'::uuid
     OR p_principal IS NULL OR p_principal = '00000000-0000-0000-0000-000000000000'::uuid
     OR p_epoch IS NULL OR p_epoch < 0
     OR p_operation IS NULL OR p_operation !~ '^[a-z][a-z0-9_.]{0,95}$'
     OR p_fingerprint IS NULL OR p_fingerprint !~ '^[0-9a-f]{64}$' THEN
    RAISE EXCEPTION 'invalid quota lease spend' USING ERRCODE = '22023';
  END IF;
  -- PG partition uniqueness includes occurred_at. Serialize logical keys across partitions
  -- before inspecting the journal, including a retry whose replacement lease crosses midnight.
  v_operation_lock := hashtextextended('quota-lease-op:' || p_tenant || ':' || p_operation_id, 0);
  v_slot_lock := hashtextextended('quota-lease-slot:' || p_lease || ':' || p_slot, 0);
  PERFORM pg_advisory_xact_lock(least(v_operation_lock, v_slot_lock));
  PERFORM pg_advisory_xact_lock(greatest(v_operation_lock, v_slot_lock));
  SELECT * INTO v_existing FROM ops.usage_journal
    WHERE tenant_id=p_tenant AND operation_id=p_operation_id;
  IF FOUND THEN
    IF (v_existing.principal_id, v_existing.operation, v_existing.request_fingerprint)
       IS DISTINCT FROM (p_principal, p_operation, p_fingerprint) THEN
      RAISE EXCEPTION 'quota operation identity mismatch' USING ERRCODE = '23505';
    END IF;
    RETURN QUERY SELECT v_existing.event_id, false;
    RETURN;
  END IF;

  SELECT * INTO v_lease FROM control.quota_leases
    WHERE tenant_id=p_tenant AND lease_id=p_lease FOR SHARE;
  v_now := clock_timestamp();
  IF NOT FOUND OR v_lease.kind <> 'PERIOD' OR v_lease.state <> 'ACTIVE' OR v_lease.gateway_boot_id <> p_boot
     OR v_lease.fence_generation <> p_fence OR v_lease.window_start <> p_window
     OR v_now < v_lease.window_start OR v_now >= v_lease.expires_at
     OR p_slot >= v_lease.granted_slots THEN
    RAISE EXCEPTION 'invalid or closed quota lease slot' USING ERRCODE = '40001';
  END IF;
  IF EXISTS (SELECT FROM ops.usage_journal WHERE lease_id=p_lease AND slot=p_slot) THEN
    RAISE EXCEPTION 'quota lease slot already spent' USING ERRCODE = '23505';
  END IF;
  INSERT INTO ops.usage_journal AS j
    (tenant_id, lease_id, window_start, slot, operation_id, operation, charge_class,
     principal_id, authorization_epoch, request_fingerprint, occurred_at)
    VALUES (p_tenant,p_lease,p_window,p_slot,p_operation_id,p_operation,'ORDINARY',
            p_principal,p_epoch,p_fingerprint,v_now)
    RETURNING j.event_id INTO event_id;
  inserted := true;
  RETURN NEXT;
END;
$$;

CREATE FUNCTION control.seal_quota_lease(p_tenant uuid, p_lease uuid)
RETURNS boolean LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog AS $$
DECLARE v_state text;
BEGIN
  PERFORM control.assert_quota_lease_scope(p_tenant);
  SELECT state INTO STRICT v_state FROM control.quota_leases
    WHERE tenant_id=p_tenant AND lease_id=p_lease FOR UPDATE;
  IF v_state <> 'ACTIVE' THEN RETURN false; END IF;
  UPDATE control.quota_leases SET state='SEALED', fence_generation=fence_generation+1
    WHERE tenant_id=p_tenant AND lease_id=p_lease;
  RETURN true;
END;
$$;

CREATE FUNCTION control.settle_quota_lease(p_tenant uuid, p_lease uuid)
RETURNS bigint LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog AS $$
DECLARE v_lease control.quota_leases; v_count bigint;
BEGIN
  PERFORM control.assert_quota_lease_scope(p_tenant);
  SELECT * INTO STRICT v_lease FROM control.quota_leases
    WHERE tenant_id=p_tenant AND lease_id=p_lease FOR UPDATE;
  IF v_lease.state = 'SETTLED' THEN RETURN v_lease.settled_count; END IF;
  IF v_lease.state <> 'SEALED' THEN
    RAISE EXCEPTION 'settlement requires a sealed quota lease' USING ERRCODE = '40001';
  END IF;
  SELECT count(*) INTO v_count FROM ops.usage_journal
    WHERE tenant_id=p_tenant AND lease_id=p_lease;
  UPDATE control.quota_windows
    SET reserved=reserved-v_lease.granted_slots, consumed=consumed+v_count
    WHERE tenant_id=p_tenant AND entitlement_key=v_lease.entitlement_key AND window_start=v_lease.window_start;
  UPDATE control.quota_leases SET state='SETTLED', settled_count=v_count
    WHERE tenant_id=p_tenant AND lease_id=p_lease;
  RETURN v_count;
END;
$$;

CREATE FUNCTION control.reap_quota_leases(p_tenant uuid, p_limit integer)
RETURNS bigint LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog AS $$
DECLARE v_id uuid; v_reaped bigint := 0;
BEGIN
  PERFORM control.assert_quota_lease_scope(p_tenant);
  IF p_limit IS NULL OR p_limit < 0 THEN RAISE EXCEPTION 'invalid quota lease reaper limit' USING ERRCODE = '22023'; END IF;
  PERFORM control.ensure_usage_journal_days();
  FOR v_id IN SELECT lease_id FROM control.quota_leases
    WHERE tenant_id=p_tenant AND kind='PERIOD' AND (state='SEALED' OR (state='ACTIVE' AND expires_at<=clock_timestamp()))
    ORDER BY entitlement_key, window_start, lease_id LIMIT p_limit FOR UPDATE SKIP LOCKED
  LOOP
    PERFORM control.seal_quota_lease(p_tenant,v_id);
    PERFORM control.settle_quota_lease(p_tenant,v_id);
    v_reaped := v_reaped+1;
  END LOOP;
  RETURN v_reaped;
END;
$$;

ALTER FUNCTION control.assert_quota_lease_scope(uuid) OWNER TO role_migration_owner;
ALTER FUNCTION control.claim_quota_lease(uuid,uuid,uuid,integer,uuid) OWNER TO role_migration_owner;
ALTER FUNCTION control.spend_quota_lease(uuid,uuid,uuid,bigint,timestamptz,integer,uuid,text,uuid,bigint,text) OWNER TO role_migration_owner;
ALTER FUNCTION control.seal_quota_lease(uuid,uuid) OWNER TO role_migration_owner;
ALTER FUNCTION control.settle_quota_lease(uuid,uuid) OWNER TO role_migration_owner;
ALTER FUNCTION control.reap_quota_leases(uuid,integer) OWNER TO role_migration_owner;
REVOKE ALL ON FUNCTION control.assert_quota_lease_scope(uuid),
  control.claim_quota_lease(uuid,uuid,uuid,integer,uuid),
  control.spend_quota_lease(uuid,uuid,uuid,bigint,timestamptz,integer,uuid,text,uuid,bigint,text),
  control.seal_quota_lease(uuid,uuid), control.settle_quota_lease(uuid,uuid),
  control.reap_quota_leases(uuid,integer) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION control.claim_quota_lease(uuid,uuid,uuid,integer,uuid),
  control.spend_quota_lease(uuid,uuid,uuid,bigint,timestamptz,integer,uuid,text,uuid,bigint,text)
  TO role_gateway;
GRANT EXECUTE ON FUNCTION control.seal_quota_lease(uuid,uuid), control.settle_quota_lease(uuid,uuid),
  control.reap_quota_leases(uuid,integer) TO role_maintenance;
