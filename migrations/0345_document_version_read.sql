-- Baseline §8.3.1, ADR-0115 A1: canonical blocks survive upload temp bytes.
ALTER TABLE private.subjects
  DROP CONSTRAINT subjects_kind_check,
  ADD CONSTRAINT subjects_kind_check
    CHECK (kind IN ('PERSON', 'ORGANISATION', 'BUSINESS', 'BRAND', 'PRODUCT', 'WEBSITE', 'DOCUMENT')),
  ADD CONSTRAINT document_subject_identity
    CHECK (kind <> 'DOCUMENT' OR (display_name = 'DOCUMENT' AND merged_into IS NULL)),
  ADD CONSTRAINT subjects_tenant_id_kind_unique UNIQUE (tenant_id, subject_id, kind);

ALTER TABLE private.artifacts ALTER COLUMN object_locator DROP NOT NULL;
ALTER TABLE private.observations
  ADD CONSTRAINT observations_tenant_source_identity UNIQUE (tenant_id, evidence_id, observation_id);

CREATE TABLE private.document_versions (
  tenant_id uuid NOT NULL,
  version_id uuid NOT NULL DEFAULT uuidv7() CHECK (uuid_extract_version(version_id) IS NOT DISTINCT FROM 7),
  document_id uuid NOT NULL,
  document_kind text GENERATED ALWAYS AS ('DOCUMENT') STORED NOT NULL,
  receipt_evidence_id uuid NOT NULL,
  title text NOT NULL,
  version_label text,
  PRIMARY KEY (tenant_id, version_id),
  UNIQUE (tenant_id, receipt_evidence_id),
  FOREIGN KEY (tenant_id, document_id, document_kind)
    REFERENCES private.subjects (tenant_id, subject_id, kind) ON DELETE CASCADE,
  FOREIGN KEY (tenant_id, receipt_evidence_id)
    REFERENCES private.evidence_objects (tenant_id, evidence_id) ON DELETE CASCADE
);
CREATE INDEX document_versions_document_idx ON private.document_versions (tenant_id, document_id);

CREATE TABLE private.document_receipts (
  tenant_id uuid NOT NULL,
  evidence_id uuid NOT NULL,
  ingest_channel text NOT NULL CHECK (ingest_channel IN ('UPLOAD_API', 'MCP_TEXT', 'HOST_HOOK', 'MIGRATION')),
  received_payload_kind text NOT NULL CHECK (received_payload_kind IN ('ORIGINAL_BYTES', 'FULL_TEXT', 'EXCERPT', 'SUMMARY')),
  original_bytes_verified boolean NOT NULL,
  original_retained boolean NOT NULL DEFAULT false CHECK (NOT original_retained),
  coverage text NOT NULL CHECK (coverage IN ('FULL', 'PARTIAL', 'UNKNOWN')),
  attribution_mode text NOT NULL CHECK (attribution_mode IN ('WHOLE', 'SPAN')),
  source_claims jsonb NOT NULL DEFAULT '{}'::jsonb,
  PRIMARY KEY (tenant_id, evidence_id),
  FOREIGN KEY (tenant_id, evidence_id)
    REFERENCES private.document_versions (tenant_id, receipt_evidence_id) ON DELETE CASCADE
);

CREATE TABLE private.document_extractions (
  tenant_id uuid NOT NULL,
  extraction_id uuid NOT NULL DEFAULT uuidv7(),
  receipt_evidence_id uuid NOT NULL,
  observation_id uuid NOT NULL,
  processor text NOT NULL,
  processor_version text NOT NULL,
  config_sha256 bytea NOT NULL CHECK (octet_length(config_sha256) = 32),
  PRIMARY KEY (tenant_id, extraction_id),
  -- C-M17-1 serves the extraction published with this receipt.
  UNIQUE (tenant_id, receipt_evidence_id),
  FOREIGN KEY (tenant_id, receipt_evidence_id)
    REFERENCES private.document_receipts (tenant_id, evidence_id) ON DELETE CASCADE,
  FOREIGN KEY (tenant_id, receipt_evidence_id, observation_id)
    REFERENCES private.observations (tenant_id, evidence_id, observation_id) ON DELETE CASCADE
);

CREATE TABLE private.document_nodes (
  tenant_id uuid NOT NULL,
  extraction_id uuid NOT NULL,
  ordinal integer NOT NULL CHECK (ordinal >= 0),
  body text NOT NULL CHECK (octet_length(body) BETWEEN 1 AND 1500),
  PRIMARY KEY (tenant_id, extraction_id, ordinal),
  FOREIGN KEY (tenant_id, extraction_id)
    REFERENCES private.document_extractions (tenant_id, extraction_id) ON DELETE CASCADE
);

ALTER TABLE private.document_versions OWNER TO role_migration_owner;
ALTER TABLE private.document_receipts OWNER TO role_migration_owner;
ALTER TABLE private.document_extractions OWNER TO role_migration_owner;
ALTER TABLE private.document_nodes OWNER TO role_migration_owner;

REVOKE ALL ON private.document_versions, private.document_receipts, private.document_extractions, private.document_nodes
  FROM PUBLIC, role_gateway, role_private_worker, role_consolidation_worker, role_public_worker,
       role_retrieval_worker, role_batch_issuer, role_maintenance, role_admin;
GRANT SELECT ON private.document_versions, private.document_receipts, private.document_extractions, private.document_nodes
  TO role_gateway;

ALTER TABLE private.document_versions ENABLE ROW LEVEL SECURITY;
ALTER TABLE private.document_versions FORCE ROW LEVEL SECURITY;
CREATE POLICY document_versions_tenant ON private.document_versions AS RESTRICTIVE
  USING (tenant_id = NULLIF(current_setting('humaux.tenant_id', true), '')::uuid)
  WITH CHECK (tenant_id = NULLIF(current_setting('humaux.tenant_id', true), '')::uuid);
CREATE POLICY document_versions_read ON private.document_versions FOR SELECT TO role_gateway USING (
  EXISTS (
    SELECT FROM private.evidence_objects AS source
    WHERE (source.tenant_id, source.evidence_id) = (document_versions.tenant_id, document_versions.receipt_evidence_id)
      AND source.evidence_kind = 'ARTIFACT' AND source.origin_class = 'UploadedArtifact'
      AND source.data_class <> 'SECRET_MATERIAL'
  )
  AND NOT EXISTS (
    SELECT FROM ops.outbox AS event
    JOIN projection.stream_log AS stream USING (tenant_id, commit_seq)
    WHERE (event.tenant_id, event.evidence_id) = (document_versions.tenant_id, document_versions.receipt_evidence_id)
      AND stream.state = 'TOMBSTONED'
  )
);
CREATE POLICY document_versions_erasure ON private.document_versions TO role_migration_owner
  USING (private.evidence_purge_root(receipt_evidence_id)) WITH CHECK (false);

ALTER TABLE private.document_receipts ENABLE ROW LEVEL SECURITY;
ALTER TABLE private.document_receipts FORCE ROW LEVEL SECURITY;
CREATE POLICY document_receipts_tenant ON private.document_receipts AS RESTRICTIVE
  USING (tenant_id = NULLIF(current_setting('humaux.tenant_id', true), '')::uuid)
  WITH CHECK (tenant_id = NULLIF(current_setting('humaux.tenant_id', true), '')::uuid);
CREATE POLICY document_receipts_read ON private.document_receipts FOR SELECT TO role_gateway USING (
  EXISTS (SELECT FROM private.document_versions AS version
          WHERE (version.tenant_id, version.receipt_evidence_id) = (document_receipts.tenant_id, document_receipts.evidence_id))
);

ALTER TABLE private.document_extractions ENABLE ROW LEVEL SECURITY;
ALTER TABLE private.document_extractions FORCE ROW LEVEL SECURITY;
CREATE POLICY document_extractions_tenant ON private.document_extractions AS RESTRICTIVE
  USING (tenant_id = NULLIF(current_setting('humaux.tenant_id', true), '')::uuid)
  WITH CHECK (tenant_id = NULLIF(current_setting('humaux.tenant_id', true), '')::uuid);
CREATE POLICY document_extractions_read ON private.document_extractions FOR SELECT TO role_gateway USING (
  EXISTS (SELECT FROM private.document_receipts AS receipt
          WHERE (receipt.tenant_id, receipt.evidence_id) = (document_extractions.tenant_id, document_extractions.receipt_evidence_id))
);

ALTER TABLE private.document_nodes ENABLE ROW LEVEL SECURITY;
ALTER TABLE private.document_nodes FORCE ROW LEVEL SECURITY;
CREATE POLICY document_nodes_tenant ON private.document_nodes AS RESTRICTIVE
  USING (tenant_id = NULLIF(current_setting('humaux.tenant_id', true), '')::uuid)
  WITH CHECK (tenant_id = NULLIF(current_setting('humaux.tenant_id', true), '')::uuid);
CREATE POLICY document_nodes_read ON private.document_nodes FOR SELECT TO role_gateway USING (
  EXISTS (SELECT FROM private.document_extractions AS extraction
          WHERE (extraction.tenant_id, extraction.extraction_id) = (document_nodes.tenant_id, document_nodes.extraction_id))
);

-- §37: the erasure journal can reduce the receipt to an anchor without deleting its Evidence ID.
CREATE FUNCTION private.purge_document_version() RETURNS trigger
LANGUAGE plpgsql SECURITY INVOKER SET search_path = pg_catalog AS $$
BEGIN
  DELETE FROM private.document_versions
  WHERE tenant_id = OLD.tenant_id AND receipt_evidence_id = OLD.evidence_id;
  RETURN NULL;
END;
$$;
ALTER FUNCTION private.purge_document_version() OWNER TO role_migration_owner;
REVOKE ALL ON FUNCTION private.purge_document_version() FROM PUBLIC;
CREATE TRIGGER purge_document_version AFTER UPDATE OF payload_sha256 ON private.evidence_objects
  FOR EACH ROW WHEN (OLD.payload_sha256 IS NOT NULL AND NEW.payload_sha256 IS NULL)
  EXECUTE FUNCTION private.purge_document_version();
