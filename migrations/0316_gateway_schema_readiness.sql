-- ADR-0059 D-C: keep the migration ledger owner-only. Expose only whether a
-- migration named by the gateway binary is missing.
CREATE FUNCTION ops.gateway_missing_migration(expected text[])
RETURNS text
LANGUAGE sql
STABLE
SECURITY DEFINER
SET search_path = pg_catalog
AS $$
    SELECT required.id
    FROM unnest(expected) WITH ORDINALITY AS required(id, position)
    WHERE NOT EXISTS (
        SELECT FROM ops.schema_migrations AS applied WHERE applied.migration_id = required.id
    )
    ORDER BY required.position
    LIMIT 1
$$;
ALTER FUNCTION ops.gateway_missing_migration(text[]) OWNER TO role_migration_owner;
REVOKE ALL ON FUNCTION ops.gateway_missing_migration(text[]) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION ops.gateway_missing_migration(text[]) TO role_gateway;
