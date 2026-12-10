-- The legacy binary still reserves BMO for these confirmed binding operations.
CREATE OR REPLACE TRIGGER reject_legacy_pin_after_journal BEFORE INSERT ON control.usage_reservations
FOR EACH ROW WHEN (NEW.operation IN ('memory.pin', 'memory.unpin', 'memory.bind', 'memory.unbind') AND NEW.operation = 'memory.pin')
EXECUTE FUNCTION control.reject_legacy_pin_after_journal();

CREATE FUNCTION control.binding_lease_plan(p_tenant uuid, p_operation_id uuid)
RETURNS TABLE (plan_version_id uuid, window_start timestamptz)
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog AS $$
BEGIN
  PERFORM control.assert_quota_lease_scope(p_tenant);
  IF EXISTS (SELECT FROM ops.usage_journal j
      WHERE j.tenant_id = p_tenant AND j.operation_id = p_operation_id) THEN
    RAISE EXCEPTION 'binding operation already journaled' USING ERRCODE = '40001';
  END IF;
  -- Return prior keys to 0351's locked routing and the legacy retired-key check before claiming capacity.
  IF EXISTS (SELECT FROM control.usage_reservations r
      WHERE r.tenant_id = p_tenant AND r.request_id = p_operation_id)
    OR EXISTS (SELECT FROM control.recovered_usage_keys k
      WHERE k.tenant_id = p_tenant AND k.request_id = p_operation_id) THEN
    RETURN;
  END IF;
  RETURN QUERY SELECT p.plan_version_id, p.window_start FROM control.pin_lease_plan(p_tenant) p;
END;
$$;

ALTER FUNCTION control.binding_lease_plan(uuid,uuid) OWNER TO role_migration_owner;
REVOKE ALL ON FUNCTION control.binding_lease_plan(uuid,uuid) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION control.binding_lease_plan(uuid,uuid) TO role_gateway;
