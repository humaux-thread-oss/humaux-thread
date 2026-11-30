CREATE FUNCTION control.import_scratch_credential_projection(p_epoch bigint, p_keys jsonb)
RETURNS bigint
LANGUAGE plpgsql
SECURITY INVOKER
SET search_path = pg_catalog
AS $$
DECLARE
    v_count bigint;
BEGIN
    IF current_database() <> 'humaux_thread_ci_candidate'
       OR current_user <> 'postgres'
       OR current_setting('listen_addresses') <> ''
       OR inet_server_addr() IS NOT NULL
       OR NOT EXISTS (
           SELECT FROM pg_database d JOIN pg_roles r ON r.rolname = current_user
           WHERE d.datname = current_database() AND r.rolsuper
           AND shobj_description(d.oid, 'pg_database') = 'humaux-dr-01b-scratch'
       ) THEN
        RAISE EXCEPTION 'credential import requires an isolated scratch database' USING ERRCODE = '42501';
    END IF;

    LOCK TABLE control.credential_pepper_state IN SHARE ROW EXCLUSIVE MODE;
    IF EXISTS (SELECT FROM control.credential_pepper_state WHERE id AND rehash_open) THEN
        RAISE EXCEPTION 'target DB pepper window is open' USING ERRCODE = '55000';
    END IF;
    IF p_epoch IS NULL OR p_epoch < 0 OR p_keys IS NULL OR jsonb_typeof(p_keys) <> 'array'
       OR EXISTS (SELECT FROM control.api_keys) THEN
        RAISE EXCEPTION 'invalid scratch credential import state' USING ERRCODE = '22023';
    END IF;

    INSERT INTO control.credential_pepper_state (id, epoch, rehash_open)
    VALUES (true, p_epoch, false)
    ON CONFLICT (id) DO UPDATE SET epoch = EXCLUDED.epoch;

    INSERT INTO control.api_keys (
        api_key_id, tenant_id, prefix, authorization_version, user_id, workspace_id,
        tenant_security_epoch, user_security_epoch, scopes, allowed_cidrs, status,
        expires_at, revoked_at, created_at, updated_at, key_hash, pepper_epoch
    )
    SELECT api_key_id, tenant_id, prefix, authorization_version, user_id, workspace_id,
           tenant_security_epoch, user_security_epoch, scopes, allowed_cidrs, status,
           expires_at, revoked_at, created_at, updated_at, decode(key_hash, 'hex'), pepper_epoch
    FROM jsonb_to_recordset(p_keys) AS x(
        api_key_id uuid, tenant_id uuid, prefix text, authorization_version smallint,
        user_id uuid, workspace_id uuid, tenant_security_epoch bigint, user_security_epoch bigint,
        scopes text[], allowed_cidrs cidr[], status text, expires_at timestamptz, revoked_at timestamptz,
        created_at timestamptz, updated_at timestamptz, key_hash text, pepper_epoch bigint
    );
    GET DIAGNOSTICS v_count = ROW_COUNT;
    RETURN v_count;
END;
$$;
ALTER FUNCTION control.import_scratch_credential_projection(bigint, jsonb) OWNER TO role_migration_owner;
REVOKE ALL ON FUNCTION control.import_scratch_credential_projection(bigint, jsonb) FROM PUBLIC;
