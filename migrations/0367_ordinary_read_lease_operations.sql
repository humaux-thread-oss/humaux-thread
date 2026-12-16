-- §72.2.1: widen the existing lease gates before deploying the gateway. Keep all slot identities.
ALTER TABLE control.memory_get_lease_slots
  DROP CONSTRAINT memory_get_lease_slots_operation_check,
  ADD CONSTRAINT memory_get_lease_slots_operation_check CHECK (operation IN (
      'memory.get','memory.enumerate','memory.grep','context.assemble',
      'continuity.get','experience_lookup.lookup','recall.search','artifact.get'));

CREATE OR REPLACE FUNCTION control.hold_memory_read_slot(
  p_tenant uuid, p_request uuid, p_principal uuid, p_epoch bigint, p_fingerprint text,
  p_lease uuid, p_boot uuid, p_fence bigint, p_window timestamptz, p_slot integer, p_audit uuid, p_operation text
) RETURNS TABLE (plan_version_id uuid, expires_at timestamptz, observed_at timestamptz)
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog AS $$
DECLARE
  v_lease control.quota_leases;
  v_now timestamptz;
BEGIN
  PERFORM control.lock_memory_get_request(p_tenant,p_request);
  IF p_operation IS NULL OR p_operation NOT IN (
      'memory.get','memory.enumerate','memory.grep','context.assemble',
      'continuity.get','experience_lookup.lookup','recall.search','artifact.get')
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

CREATE OR REPLACE TRIGGER guard_memory_get_lease_hold BEFORE INSERT ON control.audit_events
FOR EACH ROW WHEN (NEW.resource_type = 'MCP_OPERATION' AND NEW.resource_id IN (
      'memory.get','memory.enumerate','memory.grep','context.assemble',
      'continuity.get','experience_lookup.lookup','recall.search','artifact.get')
  AND NEW.action = 'MCP_QUOTA_RESERVED' AND NEW.metadata ? 'plan')
EXECUTE FUNCTION control.guard_memory_get_lease_hold();

CREATE OR REPLACE TRIGGER reject_legacy_memory_get_after_lease BEFORE INSERT ON control.usage_reservations
FOR EACH ROW WHEN (CURRENT_USER = 'role_gateway' OR NEW.operation IN (
      'memory.get','memory.enumerate','memory.grep','context.assemble',
      'continuity.get','experience_lookup.lookup','recall.search','artifact.get'))
EXECUTE FUNCTION control.reject_legacy_memory_get_after_lease();

CREATE OR REPLACE TRIGGER guard_memory_get_terminal_audit BEFORE INSERT ON control.audit_events
FOR EACH ROW WHEN (NEW.resource_type = 'MCP_OPERATION' AND NEW.resource_id IN (
      'memory.get','memory.enumerate','memory.grep','context.assemble',
      'continuity.get','experience_lookup.lookup','recall.search','artifact.get')
  AND NEW.action IN ('MCP_QUOTA_CONSUMED','MCP_QUOTA_RELEASED') AND NEW.metadata ? 'plan')
EXECUTE FUNCTION control.guard_memory_get_terminal_audit();

CREATE OR REPLACE FUNCTION control.require_memory_get_lease_hold() RETURNS trigger
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog AS $$
BEGIN
  -- The generic spend door already serializes each slot. Only an armed read
  -- transition may write its held slot, so this check need not take the request lock late.
  IF NEW.operation IN (
      'memory.get','memory.enumerate','memory.grep','context.assemble',
      'continuity.get','experience_lookup.lookup','recall.search','artifact.get') THEN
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
