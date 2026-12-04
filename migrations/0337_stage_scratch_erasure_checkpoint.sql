-- ADR-0121 D-E: enter independent restore pins through an M19 scratch-only door.
CREATE FUNCTION control.stage_scratch_erasure_checkpoint(
    p_backup_generation uuid, p_backup_record_no bigint, p_backup_sha256 bytea,
    p_cutover_generation uuid, p_cutover_record_no bigint, p_cutover_sha256 bytea,
    p_confirmations uuid[]
) RETURNS void
LANGUAGE plpgsql SECURITY INVOKER SET search_path = pg_catalog
AS $$
BEGIN
    IF NOT private.erasure_replay_scratch() THEN
        RAISE EXCEPTION 'ERASURE_REPLAY_REQUIRES_SCRATCH' USING ERRCODE = '42501';
    END IF;
    INSERT INTO control.erasure_replay_checkpoint (
        singleton, backup_generation, backup_record_no, backup_sha256,
        cutover_generation, cutover_record_no, cutover_sha256, confirmations
    ) VALUES (true, p_backup_generation, p_backup_record_no, p_backup_sha256,
              p_cutover_generation, p_cutover_record_no, p_cutover_sha256, p_confirmations);
END;
$$;
ALTER FUNCTION control.stage_scratch_erasure_checkpoint(uuid, bigint, bytea, uuid, bigint, bytea, uuid[])
    OWNER TO role_migration_owner;
REVOKE ALL ON FUNCTION control.stage_scratch_erasure_checkpoint(uuid, bigint, bytea, uuid, bigint, bytea, uuid[])
    FROM PUBLIC;
