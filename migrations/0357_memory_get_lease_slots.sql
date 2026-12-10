CREATE TABLE control.memory_get_lease_slots (
  tenant_id uuid NOT NULL,
  request_id uuid NOT NULL,
  principal_id uuid NOT NULL,
  authorization_epoch bigint NOT NULL CHECK (authorization_epoch >= 0),
  request_fingerprint text NOT NULL CHECK (request_fingerprint ~ '^[0-9a-f]{64}$'),
  lease_id uuid NOT NULL,
  gateway_boot_id uuid NOT NULL,
  fence_generation bigint NOT NULL CHECK (fence_generation > 0),
  window_start timestamptz NOT NULL,
  slot integer NOT NULL CHECK (slot >= 0),
  plan_version_id uuid NOT NULL,
  reserved_audit_id uuid NOT NULL,
  terminal_audit_id uuid,
  journal_event_id uuid,
  state text NOT NULL DEFAULT 'HELD' CHECK (state IN ('HELD', 'CONSUMED', 'RELEASED')),
  PRIMARY KEY (tenant_id, request_id),
  FOREIGN KEY (tenant_id, lease_id, window_start)
    REFERENCES control.quota_leases (tenant_id, lease_id, window_start),
  CHECK ((state = 'CONSUMED') = (journal_event_id IS NOT NULL)),
  CHECK (state = 'HELD' OR terminal_audit_id IS NOT NULL)
);
CREATE UNIQUE INDEX memory_get_lease_slots_one_owner
  ON control.memory_get_lease_slots (lease_id, slot) WHERE state <> 'RELEASED';
ALTER TABLE control.memory_get_lease_slots OWNER TO role_migration_owner;
ALTER TABLE control.memory_get_lease_slots ENABLE ROW LEVEL SECURITY;
ALTER TABLE control.memory_get_lease_slots FORCE ROW LEVEL SECURITY;
CREATE POLICY memory_get_lease_slots_owner_tenant ON control.memory_get_lease_slots TO role_migration_owner
  USING (tenant_id = NULLIF(current_setting('humaux.tenant_id', true), '')::uuid)
  WITH CHECK (tenant_id = NULLIF(current_setting('humaux.tenant_id', true), '')::uuid);
REVOKE ALL ON control.memory_get_lease_slots FROM PUBLIC, role_gateway, role_private_worker,
  role_consolidation_worker, role_public_worker, role_retrieval_worker, role_maintenance,
  role_batch_issuer, role_admin, role_health_reader;

CREATE FUNCTION control.lock_memory_get_request(p_tenant uuid, p_request uuid)
RETURNS void LANGUAGE plpgsql SET search_path = pg_catalog AS $$
BEGIN
  PERFORM control.assert_quota_lease_scope(p_tenant);
  IF p_request IS NULL OR p_request = '00000000-0000-0000-0000-000000000000'::uuid THEN
    RAISE EXCEPTION 'invalid memory.get request id' USING ERRCODE = '22023';
  END IF;
  PERFORM pg_advisory_xact_lock(hashtextextended('quota-request:' || p_tenant || ':' || p_request, 0));
END;
$$;

CREATE FUNCTION control.hold_memory_get_slot(
  p_tenant uuid, p_request uuid, p_principal uuid, p_epoch bigint, p_fingerprint text,
  p_lease uuid, p_boot uuid, p_fence bigint, p_window timestamptz, p_slot integer, p_audit uuid
) RETURNS TABLE (plan_version_id uuid, expires_at timestamptz, observed_at timestamptz)
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog AS $$
DECLARE
  v_lease control.quota_leases;
  v_now timestamptz;
BEGIN
  PERFORM control.lock_memory_get_request(p_tenant,p_request);
  IF p_principal IS NULL OR p_principal = '00000000-0000-0000-0000-000000000000'::uuid
     OR p_epoch IS NULL OR p_epoch < 0 OR p_fingerprint IS NULL OR p_fingerprint !~ '^[0-9a-f]{64}$'
     OR p_lease IS NULL OR p_boot IS NULL OR p_fence IS NULL OR p_fence <= 0
     OR p_window IS NULL OR NOT isfinite(p_window) OR p_slot IS NULL OR p_slot < 0
     OR p_audit IS NULL THEN
    RAISE EXCEPTION 'invalid memory.get slot identity' USING ERRCODE = '22023';
  END IF;
  IF EXISTS (SELECT FROM control.memory_get_lease_slots h
       WHERE (h.tenant_id,h.request_id) = (p_tenant,p_request))
     OR EXISTS (SELECT FROM control.memory_get_lease_hold(p_tenant,p_request))
     OR NOT control.route_pin_charge(p_tenant,p_request,
         (SELECT l.plan_version_id FROM control.quota_leases l
           WHERE (l.tenant_id,l.lease_id) = (p_tenant,p_lease)),p_window) THEN
    RAISE EXCEPTION 'memory.get quota request already occupied or has no lease terms' USING ERRCODE = '40001';
  END IF;
  PERFORM pg_advisory_xact_lock(hashtextextended('quota-lease-slot:' || p_lease || ':' || p_slot, 0));
  SELECT * INTO v_lease FROM control.quota_leases l
   WHERE (l.tenant_id,l.lease_id) = (p_tenant,p_lease) FOR SHARE;
  v_now := clock_timestamp();
  IF NOT FOUND OR v_lease.kind <> 'PERIOD' OR v_lease.state <> 'ACTIVE'
     OR (v_lease.gateway_boot_id,v_lease.fence_generation,v_lease.window_start) <> (p_boot,p_fence,p_window)
     OR v_now < p_window OR v_now >= v_lease.expires_at OR p_slot >= v_lease.granted_slots
     OR EXISTS (SELECT FROM ops.usage_journal j WHERE (j.lease_id,j.slot) = (p_lease,p_slot)) THEN
    RAISE EXCEPTION 'invalid or closed memory.get lease slot' USING ERRCODE = '40001';
  END IF;
  INSERT INTO control.memory_get_lease_slots (tenant_id,request_id,principal_id,authorization_epoch,
    request_fingerprint,lease_id,gateway_boot_id,fence_generation,window_start,slot,plan_version_id,reserved_audit_id)
  VALUES (p_tenant,p_request,p_principal,p_epoch,p_fingerprint,p_lease,p_boot,p_fence,p_window,p_slot,
    v_lease.plan_version_id,p_audit);
  RETURN QUERY SELECT v_lease.plan_version_id,v_lease.expires_at,v_now;
END;
$$;

CREATE FUNCTION control.finish_memory_get_slot(
  p_tenant uuid, p_request uuid, p_principal uuid, p_epoch bigint, p_fingerprint text,
  p_lease uuid, p_boot uuid, p_fence bigint, p_window timestamptz, p_slot integer,
  p_consume boolean, p_audit uuid
) RETURNS TABLE (state text, event_id uuid, transitioned boolean)
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog AS $$
DECLARE
  v_hold control.memory_get_lease_slots;
  v_event uuid;
  v_inserted boolean;
BEGIN
  PERFORM control.lock_memory_get_request(p_tenant,p_request);
  IF p_consume IS NULL OR p_audit IS NULL THEN
    RAISE EXCEPTION 'invalid memory.get settlement' USING ERRCODE = '22023';
  END IF;
  SELECT * INTO v_hold FROM control.memory_get_lease_slots h
   WHERE (h.tenant_id,h.request_id) = (p_tenant,p_request);
  IF NOT FOUND OR (v_hold.principal_id,v_hold.authorization_epoch,v_hold.request_fingerprint)
        IS DISTINCT FROM (p_principal,p_epoch,p_fingerprint)
     OR (v_hold.lease_id,v_hold.gateway_boot_id,v_hold.fence_generation,v_hold.window_start,v_hold.slot)
        IS DISTINCT FROM (p_lease,p_boot,p_fence,p_window,p_slot) THEN
    RAISE EXCEPTION 'memory.get hold identity mismatch' USING ERRCODE = '40001';
  END IF;
  IF v_hold.state <> 'HELD' THEN
    RETURN QUERY SELECT v_hold.state,v_hold.journal_event_id,false;
    RETURN;
  END IF;
  IF EXISTS (SELECT FROM control.audit_events a
       WHERE (a.tenant_id,a.audit_event_id) = (p_tenant,p_audit)) THEN
    RAISE EXCEPTION 'memory.get settlement audit already exists' USING ERRCODE = '40001';
  END IF;
  UPDATE control.memory_get_lease_slots h SET terminal_audit_id = p_audit
   WHERE (h.tenant_id,h.request_id) = (p_tenant,p_request);
  IF p_consume THEN
    SELECT s.event_id,s.inserted INTO STRICT v_event,v_inserted
      FROM control.spend_quota_lease(p_tenant,v_hold.lease_id,v_hold.gateway_boot_id,
        v_hold.fence_generation,v_hold.window_start,v_hold.slot,p_request,'memory.get',
        p_principal,p_epoch,p_fingerprint) s;
    IF NOT v_inserted THEN
      RAISE EXCEPTION 'memory.get held slot already consumed' USING ERRCODE = '40001';
    END IF;
    v_hold.state := 'CONSUMED';
  ELSE
    IF EXISTS (SELECT FROM ops.usage_journal j WHERE (j.tenant_id,j.operation_id) = (p_tenant,p_request)) THEN
      RAISE EXCEPTION 'memory.get released slot already consumed' USING ERRCODE = '40001';
    END IF;
    v_hold.state := 'RELEASED';
  END IF;
  UPDATE control.memory_get_lease_slots h SET state = v_hold.state, journal_event_id = v_event
   WHERE (h.tenant_id,h.request_id) = (p_tenant,p_request);
  RETURN QUERY SELECT v_hold.state,v_event,true;
END;
$$;

CREATE FUNCTION control.read_memory_get_slot(
  p_tenant uuid, p_request uuid, p_principal uuid, p_epoch bigint, p_fingerprint text
) RETURNS TABLE (state text, event_id uuid, reusable boolean, lease_id uuid, gateway_boot_id uuid,
    fence_generation bigint, window_start timestamptz, slot integer)
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog AS $$
BEGIN
  PERFORM control.lock_memory_get_request(p_tenant,p_request);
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
   WHERE (h.tenant_id,h.request_id,h.principal_id,h.authorization_epoch,h.request_fingerprint)
       = (p_tenant,p_request,p_principal,p_epoch,p_fingerprint);
END;
$$;

CREATE FUNCTION control.require_memory_get_slot_audit() RETURNS trigger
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
         AND a.resource_type = 'MCP_OPERATION' AND a.resource_id = 'memory.get'
         AND a.action = v_action AND a.metadata->>'plan' = NEW.plan_version_id::text
         AND (v_action <> 'MCP_QUOTA_RESERVED' OR a.result = 'OK')) THEN
    RAISE EXCEPTION 'memory.get slot requires the matching quota audit' USING ERRCODE = '23514';
  END IF;
  RETURN NULL;
END;
$$;
CREATE CONSTRAINT TRIGGER require_memory_get_slot_audit
AFTER INSERT OR UPDATE ON control.memory_get_lease_slots DEFERRABLE INITIALLY DEFERRED
FOR EACH ROW EXECUTE FUNCTION control.require_memory_get_slot_audit();

CREATE FUNCTION control.guard_memory_get_terminal_audit() RETURNS trigger
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog AS $$
DECLARE
  v_request uuid := NEW.request_id::uuid;
  v_hold control.memory_get_lease_slots;
BEGIN
  PERFORM control.lock_memory_get_request(NEW.tenant_id,v_request);
  SELECT * INTO v_hold FROM control.memory_get_lease_slots h
   WHERE (h.tenant_id,h.request_id) = (NEW.tenant_id,v_request);
  IF FOUND AND (
       (v_hold.terminal_audit_id,v_hold.principal_id::text,v_hold.plan_version_id::text)
          IS DISTINCT FROM (NEW.audit_event_id,NEW.actor_id,NEW.metadata->>'plan')
       OR (v_hold.state,NEW.action) NOT IN
          (('CONSUMED','MCP_QUOTA_CONSUMED'),('RELEASED','MCP_QUOTA_RELEASED'))
  ) THEN
    RAISE EXCEPTION 'memory.get quota audit has no matching slot settlement' USING ERRCODE = '23514';
  END IF;
  RETURN NEW;
END;
$$;
CREATE TRIGGER guard_memory_get_terminal_audit BEFORE INSERT ON control.audit_events
FOR EACH ROW WHEN (NEW.resource_type = 'MCP_OPERATION' AND NEW.resource_id = 'memory.get'
  AND NEW.action IN ('MCP_QUOTA_CONSUMED','MCP_QUOTA_RELEASED') AND NEW.metadata ? 'plan')
EXECUTE FUNCTION control.guard_memory_get_terminal_audit();

CREATE OR REPLACE FUNCTION control.reject_legacy_memory_get_after_lease() RETURNS trigger
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog AS $$
BEGIN
  PERFORM control.lock_memory_get_request(NEW.tenant_id,NEW.request_id);
  IF EXISTS (SELECT FROM control.memory_get_lease_slots h
       WHERE (h.tenant_id,h.request_id) = (NEW.tenant_id,NEW.request_id))
     OR EXISTS (SELECT FROM control.memory_get_lease_hold(NEW.tenant_id,NEW.request_id))
     OR EXISTS (SELECT FROM ops.usage_journal j
         WHERE (j.tenant_id,j.operation_id) = (NEW.tenant_id,NEW.request_id)) THEN
    RAISE EXCEPTION 'memory.get quota request already occupied' USING ERRCODE = '40001';
  END IF;
  RETURN NEW;
END;
$$;

CREATE OR REPLACE FUNCTION control.require_memory_get_lease_hold() RETURNS trigger
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog AS $$
BEGIN
  -- The generic spend door already serializes each slot. Only an armed memory.get
  -- transition may write its held slot, so this check need not take the request lock late.
  IF NEW.operation = 'memory.get' THEN
    IF NOT EXISTS (SELECT FROM control.memory_get_lease_slots h
         WHERE (h.tenant_id,h.request_id,h.principal_id,h.authorization_epoch,h.request_fingerprint,
                h.lease_id,h.window_start,h.slot)
           = (NEW.tenant_id,NEW.operation_id,NEW.principal_id,NEW.authorization_epoch,NEW.request_fingerprint,
              NEW.lease_id,NEW.window_start,NEW.slot)
           AND h.state = 'HELD' AND h.terminal_audit_id IS NOT NULL) THEN
      RAISE EXCEPTION 'memory.get spend requires the matching held slot' USING ERRCODE = '40001';
    END IF;
  ELSIF EXISTS (SELECT FROM control.memory_get_lease_slots h
       WHERE (h.tenant_id,h.lease_id,h.slot) = (NEW.tenant_id,NEW.lease_id,NEW.slot)
         AND h.state <> 'RELEASED') THEN
    RAISE EXCEPTION 'quota lease slot is occupied by memory.get' USING ERRCODE = '40001';
  END IF;
  RETURN NEW;
END;
$$;
CREATE OR REPLACE TRIGGER require_memory_get_lease_hold BEFORE INSERT ON ops.usage_journal
FOR EACH ROW EXECUTE FUNCTION control.require_memory_get_lease_hold();

ALTER FUNCTION control.lock_memory_get_request(uuid,uuid) OWNER TO role_migration_owner;
ALTER FUNCTION control.hold_memory_get_slot(uuid,uuid,uuid,bigint,text,uuid,uuid,bigint,timestamptz,integer,uuid)
  OWNER TO role_migration_owner;
ALTER FUNCTION control.finish_memory_get_slot(uuid,uuid,uuid,bigint,text,uuid,uuid,bigint,timestamptz,integer,boolean,uuid)
  OWNER TO role_migration_owner;
ALTER FUNCTION control.read_memory_get_slot(uuid,uuid,uuid,bigint,text) OWNER TO role_migration_owner;
ALTER FUNCTION control.require_memory_get_slot_audit() OWNER TO role_migration_owner;
ALTER FUNCTION control.guard_memory_get_terminal_audit() OWNER TO role_migration_owner;
REVOKE ALL ON FUNCTION control.lock_memory_get_request(uuid,uuid),
  control.hold_memory_get_slot(uuid,uuid,uuid,bigint,text,uuid,uuid,bigint,timestamptz,integer,uuid),
  control.finish_memory_get_slot(uuid,uuid,uuid,bigint,text,uuid,uuid,bigint,timestamptz,integer,boolean,uuid),
  control.read_memory_get_slot(uuid,uuid,uuid,bigint,text),
  control.require_memory_get_slot_audit(), control.guard_memory_get_terminal_audit() FROM PUBLIC;
GRANT EXECUTE ON FUNCTION
  control.hold_memory_get_slot(uuid,uuid,uuid,bigint,text,uuid,uuid,bigint,timestamptz,integer,uuid),
  control.finish_memory_get_slot(uuid,uuid,uuid,bigint,text,uuid,uuid,bigint,timestamptz,integer,boolean,uuid),
  control.read_memory_get_slot(uuid,uuid,uuid,bigint,text) TO role_gateway;
