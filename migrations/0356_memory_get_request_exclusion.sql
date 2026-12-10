-- A lease-backed memory.get records its selected plan with the committed RESERVED
-- audit. The old gateway emits the same action without plan metadata.
CREATE FUNCTION control.memory_get_lease_hold(p_tenant uuid, p_request uuid)
RETURNS TABLE (actor_id text, plan_version text)
LANGUAGE sql STABLE SET search_path = pg_catalog AS $$
  SELECT a.actor_id, a.metadata->>'plan'
    FROM control.audit_events a
   WHERE a.tenant_id = p_tenant AND a.request_id = p_request::text
     AND a.resource_type = 'MCP_OPERATION' AND a.resource_id = 'memory.get'
     AND a.action = 'MCP_QUOTA_RESERVED' AND a.result = 'OK' AND a.metadata ? 'plan'
$$;

CREATE FUNCTION control.guard_memory_get_lease_hold() RETURNS trigger
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog AS $$
DECLARE
  v_request uuid := NEW.request_id::uuid;
BEGIN
  PERFORM control.assert_quota_lease_scope(NEW.tenant_id);
  IF NEW.request_id <> v_request::text OR v_request = '00000000-0000-0000-0000-000000000000'::uuid
     OR NEW.result <> 'OK' OR NEW.actor_id <> NEW.actor_id::uuid::text THEN
    RAISE EXCEPTION 'invalid memory.get lease hold' USING ERRCODE = '22023';
  END IF;
  PERFORM pg_advisory_xact_lock(hashtextextended('quota-request:' || NEW.tenant_id || ':' || v_request, 0));
  IF EXISTS (SELECT FROM control.usage_reservations r
         WHERE (r.tenant_id,r.request_id) = (NEW.tenant_id,v_request))
     OR EXISTS (SELECT FROM control.recovered_usage_keys k
         WHERE (k.tenant_id,k.request_id) = (NEW.tenant_id,v_request))
     OR EXISTS (SELECT FROM ops.usage_journal j
         WHERE (j.tenant_id,j.operation_id) = (NEW.tenant_id,v_request))
     OR EXISTS (SELECT FROM control.memory_get_lease_hold(NEW.tenant_id,v_request)) THEN
    RAISE EXCEPTION 'memory.get quota request already occupied' USING ERRCODE = '40001';
  END IF;
  IF NOT EXISTS (SELECT FROM control.pin_lease_plan(NEW.tenant_id) p
                   WHERE p.plan_version_id::text = NEW.metadata->>'plan') THEN
    RAISE EXCEPTION 'memory.get lease plan changed' USING ERRCODE = '40001';
  END IF;
  RETURN NEW;
END;
$$;

CREATE FUNCTION control.reject_legacy_memory_get_after_lease() RETURNS trigger
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog AS $$
BEGIN
  PERFORM control.assert_quota_lease_scope(NEW.tenant_id);
  PERFORM pg_advisory_xact_lock(hashtextextended('quota-request:' || NEW.tenant_id || ':' || NEW.request_id, 0));
  IF EXISTS (SELECT FROM control.memory_get_lease_hold(NEW.tenant_id,NEW.request_id))
     OR EXISTS (SELECT FROM ops.usage_journal j
         WHERE (j.tenant_id,j.operation_id) = (NEW.tenant_id,NEW.request_id)) THEN
    RAISE EXCEPTION 'memory.get quota request already occupied' USING ERRCODE = '40001';
  END IF;
  RETURN NEW;
END;
$$;

CREATE FUNCTION control.require_memory_get_lease_hold() RETURNS trigger
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog AS $$
BEGIN
  PERFORM control.assert_quota_lease_scope(NEW.tenant_id);
  PERFORM pg_advisory_xact_lock(hashtextextended('quota-request:' || NEW.tenant_id || ':' || NEW.operation_id, 0));
  IF EXISTS (SELECT FROM control.usage_reservations r
         WHERE (r.tenant_id,r.request_id) = (NEW.tenant_id,NEW.operation_id))
     OR NOT EXISTS (
      SELECT FROM control.memory_get_lease_hold(NEW.tenant_id,NEW.operation_id) h
        JOIN control.quota_leases l ON l.plan_version_id::text = h.plan_version
       WHERE (l.tenant_id,l.lease_id) = (NEW.tenant_id,NEW.lease_id)
         AND h.actor_id = NEW.principal_id::text
  ) THEN
    RAISE EXCEPTION 'memory.get spend requires the matching lease hold' USING ERRCODE = '40001';
  END IF;
  RETURN NEW;
END;
$$;

ALTER FUNCTION control.memory_get_lease_hold(uuid,uuid) OWNER TO role_migration_owner;
ALTER FUNCTION control.guard_memory_get_lease_hold() OWNER TO role_migration_owner;
ALTER FUNCTION control.reject_legacy_memory_get_after_lease() OWNER TO role_migration_owner;
ALTER FUNCTION control.require_memory_get_lease_hold() OWNER TO role_migration_owner;
REVOKE ALL ON FUNCTION control.memory_get_lease_hold(uuid,uuid), control.guard_memory_get_lease_hold(),
  control.reject_legacy_memory_get_after_lease(), control.require_memory_get_lease_hold() FROM PUBLIC;

CREATE TRIGGER guard_memory_get_lease_hold BEFORE INSERT ON control.audit_events
FOR EACH ROW WHEN (NEW.resource_type = 'MCP_OPERATION' AND NEW.resource_id = 'memory.get'
  AND NEW.action = 'MCP_QUOTA_RESERVED' AND NEW.metadata ? 'plan')
EXECUTE FUNCTION control.guard_memory_get_lease_hold();

CREATE TRIGGER reject_legacy_memory_get_after_lease BEFORE INSERT ON control.usage_reservations
FOR EACH ROW WHEN (NEW.operation = 'memory.get')
EXECUTE FUNCTION control.reject_legacy_memory_get_after_lease();

CREATE TRIGGER require_memory_get_lease_hold BEFORE INSERT ON ops.usage_journal
FOR EACH ROW WHEN (NEW.operation = 'memory.get')
EXECUTE FUNCTION control.require_memory_get_lease_hold();
