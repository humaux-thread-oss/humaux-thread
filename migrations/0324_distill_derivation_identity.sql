-- ADR-0092 D-A: defer until the same transaction has inserted the PRIMARY source link.
CREATE FUNCTION private.record_distill_derivation_identity() RETURNS trigger
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog AS $$
DECLARE
    v_source uuid;
BEGIN
    IF NEW.tenant_id IS DISTINCT FROM
       NULLIF(current_setting('humaux.tenant_id', true), '')::uuid THEN
        RAISE EXCEPTION 'invalid distill output scope' USING ERRCODE = '42501';
    END IF;

    SELECT me.evidence_id INTO v_source
      FROM private.memory_evidence me
      JOIN private.evidence_objects e
        ON e.tenant_id = NEW.tenant_id AND e.evidence_id = me.evidence_id
     WHERE me.memory_id = NEW.memory_id AND me.role = 'PRIMARY'
       AND 1 = (SELECT count(*) FROM private.memory_evidence WHERE memory_id = NEW.memory_id);
    IF NOT FOUND THEN
        RAISE EXCEPTION 'distill output requires one same-tenant PRIMARY source' USING ERRCODE = '23514';
    END IF;

    UPDATE private.memory_version_anchors
       SET live_derivation_identity = private.distill_output_identity(
           NEW.tenant_id, v_source, NEW.memory_type, NEW.content
       )
     WHERE tenant_id = NEW.tenant_id AND memory_id = NEW.memory_id
       AND erased_derivation_identity IS NULL AND live_derivation_identity IS NULL;
    IF NOT FOUND THEN
        RAISE EXCEPTION 'distill output requires a new live anchor' USING ERRCODE = '23514';
    END IF;
    RETURN NULL;
END;
$$;
ALTER FUNCTION private.record_distill_derivation_identity() OWNER TO role_migration_owner;
REVOKE ALL ON FUNCTION private.record_distill_derivation_identity() FROM PUBLIC;

CREATE CONSTRAINT TRIGGER memory_records_distill_derivation_identity
AFTER INSERT ON private.memory_records
DEFERRABLE INITIALLY DEFERRED
FOR EACH ROW
WHEN (CURRENT_USER = 'role_private_worker' AND NEW.epistemic_status = 'INTERPRETATION')
EXECUTE FUNCTION private.record_distill_derivation_identity();
