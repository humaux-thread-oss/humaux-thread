-- §72.2.1: pre-0365 slots belong to get. The request key and the active slot remain unique across reads.
ALTER TABLE control.memory_get_lease_slots
  ADD COLUMN operation text NOT NULL DEFAULT 'memory.get'
    CONSTRAINT memory_get_lease_slots_operation_check CHECK (operation IN ('memory.get','memory.enumerate'));

CREATE FUNCTION control.hold_memory_read_slot(
  p_tenant uuid, p_request uuid, p_principal uuid, p_epoch bigint, p_fingerprint text,
  p_lease uuid, p_boot uuid, p_fence bigint, p_window timestamptz, p_slot integer, p_audit uuid, p_operation text
) RETURNS TABLE (plan_version_id uuid, expires_at timestamptz, observed_at timestamptz)
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog AS $$
DECLARE
  v_lease control.quota_leases;
  v_now timestamptz;
BEGIN
  PERFORM control.lock_memory_get_request(p_tenant,p_request);
  IF p_operation IS NULL OR p_operation NOT IN ('memory.get','memory.enumerate')
     OR p_principal IS NULL OR p_principal = '00000000-0000-0000-0000-000000000000'::uuid
     OR p_epoch IS NULL OR p_epoch < 0 OR p_fingerprint IS NULL OR p_fingerprint !~ '^[0-9a-f]{64}$'
     OR p_lease IS NULL OR p_boot IS NULL OR p_fence IS NULL OR p_fence <= 0
     OR p_window IS NULL OR NOT isfinite(p_window) OR p_slot IS NULL OR p_slot < 0
     OR p_audit IS NULL THEN
    RAISE EXCEPTION 'invalid memory read slot identity' USING ERRCODE = '22023';
  END IF;
  IF EXISTS (SELECT FROM control.memory_get_lease_slots h
       WHERE (h.tenant_id,h.request_id) = (p_tenant,p_request))
     OR EXISTS (SELECT FROM control.memory_get_lease_hold(p_tenant,p_request))
     OR NOT control.route_pin_charge(p_tenant,p_request,
         (SELECT l.plan_version_id FROM control.quota_leases l
           WHERE (l.tenant_id,l.lease_id) = (p_tenant,p_lease)),p_window) THEN
    RAISE EXCEPTION 'memory read quota request already occupied or has no lease terms' USING ERRCODE = '40001';
  END IF;
  PERFORM pg_advisory_xact_lock(hashtextextended('quota-lease-slot:' || p_lease || ':' || p_slot, 0));
  SELECT * INTO v_lease FROM control.quota_leases l
   WHERE (l.tenant_id,l.lease_id) = (p_tenant,p_lease) FOR SHARE;
  v_now := clock_timestamp();
  IF NOT FOUND OR v_lease.kind <> 'PERIOD' OR v_lease.state <> 'ACTIVE'
     OR (v_lease.gateway_boot_id,v_lease.fence_generation,v_lease.window_start) <> (p_boot,p_fence,p_window)
     OR v_now < p_window OR v_now >= v_lease.expires_at OR p_slot >= v_lease.granted_slots
     OR EXISTS (SELECT FROM ops.usage_journal j WHERE (j.lease_id,j.slot) = (p_lease,p_slot)) THEN
    RAISE EXCEPTION 'invalid or closed memory read lease slot' USING ERRCODE = '40001';
  END IF;
  INSERT INTO control.memory_get_lease_slots (tenant_id,request_id,principal_id,authorization_epoch,
    request_fingerprint,lease_id,gateway_boot_id,fence_generation,window_start,slot,plan_version_id,reserved_audit_id,operation)
  VALUES (p_tenant,p_request,p_principal,p_epoch,p_fingerprint,p_lease,p_boot,p_fence,p_window,p_slot,
    v_lease.plan_version_id,p_audit,p_operation);
  RETURN QUERY SELECT v_lease.plan_version_id,v_lease.expires_at,v_now;
END;
$$;

CREATE FUNCTION control.finish_memory_read_slot(
  p_tenant uuid, p_request uuid, p_principal uuid, p_epoch bigint, p_fingerprint text,
  p_lease uuid, p_boot uuid, p_fence bigint, p_window timestamptz, p_slot integer,
  p_consume boolean, p_audit uuid, p_operation text
) RETURNS TABLE (state text, event_id uuid, transitioned boolean)
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog AS $$
DECLARE
  v_hold control.memory_get_lease_slots;
  v_event uuid;
  v_inserted boolean;
BEGIN
  PERFORM control.lock_memory_get_request(p_tenant,p_request);
  IF p_consume IS NULL OR p_audit IS NULL THEN
    RAISE EXCEPTION 'invalid memory read settlement' USING ERRCODE = '22023';
  END IF;
  SELECT * INTO v_hold FROM control.memory_get_lease_slots h
   WHERE (h.tenant_id,h.request_id) = (p_tenant,p_request);
  IF NOT FOUND OR v_hold.operation IS DISTINCT FROM p_operation
     OR (v_hold.principal_id,v_hold.authorization_epoch,v_hold.request_fingerprint)
        IS DISTINCT FROM (p_principal,p_epoch,p_fingerprint)
     OR (v_hold.lease_id,v_hold.gateway_boot_id,v_hold.fence_generation,v_hold.window_start,v_hold.slot)
        IS DISTINCT FROM (p_lease,p_boot,p_fence,p_window,p_slot) THEN
    RAISE EXCEPTION 'memory read hold identity mismatch' USING ERRCODE = '40001';
  END IF;
  IF v_hold.state <> 'HELD' THEN
    RETURN QUERY SELECT v_hold.state,v_hold.journal_event_id,false;
    RETURN;
  END IF;
  IF EXISTS (SELECT FROM control.audit_events a
       WHERE (a.tenant_id,a.audit_event_id) = (p_tenant,p_audit)) THEN
    RAISE EXCEPTION 'memory read settlement audit already exists' USING ERRCODE = '40001';
  END IF;
  UPDATE control.memory_get_lease_slots h SET terminal_audit_id = p_audit
   WHERE (h.tenant_id,h.request_id) = (p_tenant,p_request);
  IF p_consume THEN
    SELECT s.event_id,s.inserted INTO STRICT v_event,v_inserted
      FROM control.spend_quota_lease(p_tenant,v_hold.lease_id,v_hold.gateway_boot_id,
        v_hold.fence_generation,v_hold.window_start,v_hold.slot,p_request,v_hold.operation,
        p_principal,p_epoch,p_fingerprint) s;
    IF NOT v_inserted THEN
      RAISE EXCEPTION 'memory read held slot already consumed' USING ERRCODE = '40001';
    END IF;
    v_hold.state := 'CONSUMED';
  ELSE
    IF EXISTS (SELECT FROM ops.usage_journal j WHERE (j.tenant_id,j.operation_id) = (p_tenant,p_request)) THEN
      RAISE EXCEPTION 'memory read released slot already consumed' USING ERRCODE = '40001';
    END IF;
    v_hold.state := 'RELEASED';
  END IF;
  UPDATE control.memory_get_lease_slots h SET state = v_hold.state, journal_event_id = v_event
   WHERE (h.tenant_id,h.request_id) = (p_tenant,p_request);
  RETURN QUERY SELECT v_hold.state,v_event,true;
END;
$$;

CREATE FUNCTION control.lookup_memory_read_slot(
  p_tenant uuid, p_request uuid, p_principal uuid, p_epoch bigint, p_fingerprint text, p_operation text
) RETURNS TABLE (state text, event_id uuid, reusable boolean, lease_id uuid, gateway_boot_id uuid,
    fence_generation bigint, window_start timestamptz, slot integer)
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog AS $$
BEGIN
  PERFORM control.lock_memory_get_request(p_tenant,p_request);
  -- Reject cross-operation retries before a released slot can be taken out of the cache.
  IF EXISTS (SELECT FROM control.memory_get_lease_slots h
       WHERE (h.tenant_id,h.request_id) = (p_tenant,p_request)
         AND h.operation IS DISTINCT FROM p_operation) THEN
    RAISE EXCEPTION 'memory read operation mismatch' USING ERRCODE = '40001';
  END IF;
  RETURN QUERY SELECT h.state,h.journal_event_id,
      h.state = 'RELEASED' AND l.state = 'ACTIVE'
       AND l.gateway_boot_id = h.gateway_boot_id AND l.fence_generation = h.fence_generation
       AND l.expires_at > clock_timestamp()
       AND NOT EXISTS (SELECT FROM control.memory_get_lease_slots occupied
          WHERE (occupied.lease_id,occupied.slot) = (h.lease_id,h.slot) AND occupied.state <> 'RELEASED')
       AND NOT EXISTS (SELECT FROM ops.usage_journal j WHERE (j.lease_id,j.slot) = (h.lease_id,h.slot)),
      h.lease_id,h.gateway_boot_id,h.fence_generation,h.window_start,h.slot
    FROM control.memory_get_lease_slots h
    JOIN control.quota_leases l
      ON (l.tenant_id,l.lease_id,l.window_start) = (h.tenant_id,h.lease_id,h.window_start)
   WHERE h.operation = p_operation
     AND (h.tenant_id,h.request_id,h.principal_id,h.authorization_epoch,h.request_fingerprint)
       = (p_tenant,p_request,p_principal,p_epoch,p_fingerprint);
END;
$$;

CREATE OR REPLACE FUNCTION control.hold_memory_get_slot(
  p_tenant uuid, p_request uuid, p_principal uuid, p_epoch bigint, p_fingerprint text,
  p_lease uuid, p_boot uuid, p_fence bigint, p_window timestamptz, p_slot integer, p_audit uuid
) RETURNS TABLE (plan_version_id uuid, expires_at timestamptz, observed_at timestamptz)
LANGUAGE sql SECURITY DEFINER SET search_path = pg_catalog AS $$
  SELECT * FROM control.hold_memory_read_slot($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,'memory.get')
$$;

CREATE OR REPLACE FUNCTION control.finish_memory_get_slot(
  p_tenant uuid, p_request uuid, p_principal uuid, p_epoch bigint, p_fingerprint text,
  p_lease uuid, p_boot uuid, p_fence bigint, p_window timestamptz, p_slot integer,
  p_consume boolean, p_audit uuid
) RETURNS TABLE (state text, event_id uuid, transitioned boolean)
LANGUAGE sql SECURITY DEFINER SET search_path = pg_catalog AS $$
  SELECT * FROM control.finish_memory_read_slot($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,'memory.get')
$$;

CREATE OR REPLACE FUNCTION control.read_memory_get_slot(
  p_tenant uuid, p_request uuid, p_principal uuid, p_epoch bigint, p_fingerprint text
) RETURNS TABLE (state text, event_id uuid, reusable boolean, lease_id uuid, gateway_boot_id uuid,
    fence_generation bigint, window_start timestamptz, slot integer)
LANGUAGE sql SECURITY DEFINER SET search_path = pg_catalog AS $$
  SELECT * FROM control.lookup_memory_read_slot($1,$2,$3,$4,$5,'memory.get')
$$;

CREATE OR REPLACE FUNCTION control.guard_memory_get_lease_hold() RETURNS trigger
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog AS $$
DECLARE
  v_request uuid := NEW.request_id::uuid;
  v_hold control.memory_get_lease_slots;
BEGIN
  PERFORM control.assert_quota_lease_scope(NEW.tenant_id);
  IF NEW.request_id <> v_request::text OR v_request = '00000000-0000-0000-0000-000000000000'::uuid
     OR NEW.result <> 'OK' OR NEW.actor_id <> NEW.actor_id::uuid::text THEN
    RAISE EXCEPTION 'invalid memory read lease hold' USING ERRCODE = '22023';
  END IF;
  PERFORM pg_advisory_xact_lock(hashtextextended('quota-request:' || NEW.tenant_id || ':' || v_request, 0));
  SELECT * INTO v_hold FROM control.memory_get_lease_slots h
   WHERE (h.tenant_id,h.request_id) = (NEW.tenant_id,v_request);
  -- Only the 0356 get writer can reserve by audit alone.
  IF (NOT FOUND AND NEW.resource_id <> 'memory.get')
     OR (FOUND AND (v_hold.operation,v_hold.reserved_audit_id,v_hold.principal_id::text,
                    v_hold.plan_version_id::text,v_hold.state)
         IS DISTINCT FROM (NEW.resource_id,NEW.audit_event_id,NEW.actor_id,NEW.metadata->>'plan','HELD')) THEN
    RAISE EXCEPTION 'memory read reservation audit does not match its slot' USING ERRCODE = '40001';
  END IF;
  IF EXISTS (SELECT FROM control.usage_reservations r
         WHERE (r.tenant_id,r.request_id) = (NEW.tenant_id,v_request))
     OR EXISTS (SELECT FROM control.recovered_usage_keys k
         WHERE (k.tenant_id,k.request_id) = (NEW.tenant_id,v_request))
     OR EXISTS (SELECT FROM ops.usage_journal j
         WHERE (j.tenant_id,j.operation_id) = (NEW.tenant_id,v_request))
     OR EXISTS (SELECT FROM control.memory_get_lease_hold(NEW.tenant_id,v_request)) THEN
    RAISE EXCEPTION 'memory read quota request already occupied' USING ERRCODE = '40001';
  END IF;
  IF NOT EXISTS (SELECT FROM control.pin_lease_plan(NEW.tenant_id) p
                   WHERE p.plan_version_id::text = NEW.metadata->>'plan') THEN
    RAISE EXCEPTION 'memory read lease plan changed' USING ERRCODE = '40001';
  END IF;
  RETURN NEW;
END;
$$;

CREATE OR REPLACE TRIGGER guard_memory_get_lease_hold BEFORE INSERT ON control.audit_events
FOR EACH ROW WHEN (NEW.resource_type = 'MCP_OPERATION' AND NEW.resource_id IN ('memory.get','memory.enumerate')
  AND NEW.action = 'MCP_QUOTA_RESERVED' AND NEW.metadata ? 'plan')
EXECUTE FUNCTION control.guard_memory_get_lease_hold();

CREATE OR REPLACE TRIGGER reject_legacy_memory_get_after_lease BEFORE INSERT ON control.usage_reservations
FOR EACH ROW WHEN (CURRENT_USER = 'role_gateway' OR NEW.operation IN ('memory.get','memory.enumerate'))
EXECUTE FUNCTION control.reject_legacy_memory_get_after_lease();

CREATE OR REPLACE FUNCTION control.require_memory_get_slot_audit() RETURNS trigger
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog AS $$
DECLARE
  v_event uuid;
  v_action text;
BEGIN
  IF TG_OP = 'INSERT' THEN
    v_event := NEW.reserved_audit_id;
    v_action := 'MCP_QUOTA_RESERVED';
  ELSIF NEW.state = OLD.state THEN
    RETURN NULL;
  ELSE
    v_event := NEW.terminal_audit_id;
    v_action := CASE NEW.state WHEN 'CONSUMED' THEN 'MCP_QUOTA_CONSUMED' ELSE 'MCP_QUOTA_RELEASED' END;
  END IF;
  IF NOT EXISTS (SELECT FROM control.audit_events a
       WHERE (a.tenant_id,a.audit_event_id,a.actor_id,a.request_id)
           = (NEW.tenant_id,v_event,NEW.principal_id::text,NEW.request_id::text)
         AND a.resource_type = 'MCP_OPERATION' AND a.resource_id = NEW.operation
         AND a.action = v_action AND a.metadata->>'plan' = NEW.plan_version_id::text
         AND (v_action <> 'MCP_QUOTA_RESERVED' OR a.result = 'OK')) THEN
    RAISE EXCEPTION 'memory read slot requires the matching quota audit' USING ERRCODE = '23514';
  END IF;
  RETURN NULL;
END;
$$;

CREATE OR REPLACE FUNCTION control.guard_memory_get_terminal_audit() RETURNS trigger
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog AS $$
DECLARE
  v_request uuid := NEW.request_id::uuid;
  v_hold control.memory_get_lease_slots;
BEGIN
  PERFORM control.lock_memory_get_request(NEW.tenant_id,v_request);
  SELECT * INTO v_hold FROM control.memory_get_lease_slots h
   WHERE (h.tenant_id,h.request_id) = (NEW.tenant_id,v_request);
  IF (NOT FOUND AND NEW.resource_id <> 'memory.get') OR (FOUND AND (
       v_hold.operation IS DISTINCT FROM NEW.resource_id OR
       (v_hold.terminal_audit_id,v_hold.principal_id::text,v_hold.plan_version_id::text)
          IS DISTINCT FROM (NEW.audit_event_id,NEW.actor_id,NEW.metadata->>'plan')
       OR (v_hold.state,NEW.action) NOT IN
          (('CONSUMED','MCP_QUOTA_CONSUMED'),('RELEASED','MCP_QUOTA_RELEASED'))
  )) THEN
    RAISE EXCEPTION 'memory read quota audit has no matching slot settlement' USING ERRCODE = '23514';
  END IF;
  RETURN NEW;
END;
$$;
CREATE OR REPLACE TRIGGER guard_memory_get_terminal_audit BEFORE INSERT ON control.audit_events
FOR EACH ROW WHEN (NEW.resource_type = 'MCP_OPERATION' AND NEW.resource_id IN ('memory.get','memory.enumerate')
  AND NEW.action IN ('MCP_QUOTA_CONSUMED','MCP_QUOTA_RELEASED') AND NEW.metadata ? 'plan')
EXECUTE FUNCTION control.guard_memory_get_terminal_audit();

CREATE OR REPLACE FUNCTION control.spend_quota_lease(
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
  -- §72.2.1: take the same request lock as read admission before either spend lock.
  PERFORM control.lock_memory_get_request(p_tenant,p_operation_id);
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

CREATE OR REPLACE FUNCTION control.require_memory_get_lease_hold() RETURNS trigger
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog AS $$
BEGIN
  -- The generic spend door already serializes each slot. Only an armed read
  -- transition may write its held slot, so this check need not take the request lock late.
  IF NEW.operation IN ('memory.get','memory.enumerate') THEN
    IF NOT EXISTS (SELECT FROM control.memory_get_lease_slots h
         WHERE h.operation = NEW.operation
           AND (h.tenant_id,h.request_id,h.principal_id,h.authorization_epoch,h.request_fingerprint,
                h.lease_id,h.window_start,h.slot)
           = (NEW.tenant_id,NEW.operation_id,NEW.principal_id,NEW.authorization_epoch,NEW.request_fingerprint,
              NEW.lease_id,NEW.window_start,NEW.slot)
           AND h.state = 'HELD' AND h.terminal_audit_id IS NOT NULL) THEN
      RAISE EXCEPTION 'memory read spend requires the matching held slot' USING ERRCODE = '40001';
    END IF;
  ELSIF EXISTS (SELECT FROM control.memory_get_lease_slots h
       WHERE (h.tenant_id,h.request_id) = (NEW.tenant_id,NEW.operation_id))
     OR EXISTS (SELECT FROM control.memory_get_lease_hold(NEW.tenant_id,NEW.operation_id)) THEN
    RAISE EXCEPTION 'quota request is occupied by memory read' USING ERRCODE = '40001';
  ELSIF EXISTS (SELECT FROM control.memory_get_lease_slots h
       WHERE (h.tenant_id,h.lease_id,h.slot) = (NEW.tenant_id,NEW.lease_id,NEW.slot)
         AND h.state <> 'RELEASED') THEN
    RAISE EXCEPTION 'quota lease slot is occupied by memory read' USING ERRCODE = '40001';
  END IF;
  RETURN NEW;
END;
$$;
ALTER FUNCTION control.hold_memory_read_slot(uuid,uuid,uuid,bigint,text,uuid,uuid,bigint,timestamptz,integer,uuid,text)
  OWNER TO role_migration_owner;
ALTER FUNCTION control.finish_memory_read_slot(uuid,uuid,uuid,bigint,text,uuid,uuid,bigint,timestamptz,integer,boolean,uuid,text)
  OWNER TO role_migration_owner;
ALTER FUNCTION control.lookup_memory_read_slot(uuid,uuid,uuid,bigint,text,text)
  OWNER TO role_migration_owner;
REVOKE ALL ON FUNCTION
  control.hold_memory_read_slot(uuid,uuid,uuid,bigint,text,uuid,uuid,bigint,timestamptz,integer,uuid,text),
  control.finish_memory_read_slot(uuid,uuid,uuid,bigint,text,uuid,uuid,bigint,timestamptz,integer,boolean,uuid,text),
  control.lookup_memory_read_slot(uuid,uuid,uuid,bigint,text,text) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION
  control.hold_memory_read_slot(uuid,uuid,uuid,bigint,text,uuid,uuid,bigint,timestamptz,integer,uuid,text),
  control.finish_memory_read_slot(uuid,uuid,uuid,bigint,text,uuid,uuid,bigint,timestamptz,integer,boolean,uuid,text),
  control.lookup_memory_read_slot(uuid,uuid,uuid,bigint,text,text) TO role_gateway;
