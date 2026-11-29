CREATE TABLE coord.startup_read_slots (
  tenant_id uuid NOT NULL REFERENCES control.tenants(tenant_id) ON DELETE CASCADE,
  principal_id uuid NOT NULL,
  session_id uuid NOT NULL,
  sequence numeric(20, 0) NOT NULL CHECK (sequence BETWEEN 1 AND 18446744073709551615),
  kickoff_sha256 bytea NOT NULL CHECK (octet_length(kickoff_sha256) = 32),
  expires_at timestamptz NOT NULL,
  consumed boolean NOT NULL DEFAULT false,
  retired boolean NOT NULL DEFAULT false,
  PRIMARY KEY (tenant_id, principal_id, session_id)
);

ALTER TABLE coord.startup_read_slots OWNER TO role_migration_owner;
ALTER TABLE coord.startup_read_slots ENABLE ROW LEVEL SECURITY;
ALTER TABLE coord.startup_read_slots FORCE ROW LEVEL SECURITY;
CREATE POLICY tenant_isolation ON coord.startup_read_slots
  USING (tenant_id = NULLIF(current_setting('humaux.tenant_id', true), '')::uuid)
  WITH CHECK (tenant_id = NULLIF(current_setting('humaux.tenant_id', true), '')::uuid);
REVOKE ALL ON coord.startup_read_slots FROM PUBLIC, role_gateway, role_private_worker,
  role_consolidation_worker, role_public_worker, role_retrieval_worker, role_batch_issuer,
  role_maintenance, role_admin, role_health_reader;
GRANT SELECT, INSERT, UPDATE ON coord.startup_read_slots TO role_gateway;
