ALTER TABLE private.subjects
  ADD COLUMN mergeable_subject boolean GENERATED ALWAYS AS (kind <> 'DOCUMENT') STORED,
  ADD COLUMN merge_target_must_be_mergeable boolean NOT NULL DEFAULT true CHECK (merge_target_must_be_mergeable),
  ADD CONSTRAINT subjects_merge_target_kind_key UNIQUE (tenant_id, subject_id, mergeable_subject),
  ADD CONSTRAINT subjects_merge_target_kind_fk
    FOREIGN KEY (tenant_id, merged_into, merge_target_must_be_mergeable)
    REFERENCES private.subjects (tenant_id, subject_id, mergeable_subject) ON DELETE SET NULL (merged_into);

-- Keep receipt visibility fixed until the synchronization trigger takes over.
LOCK TABLE private.evidence_objects IN SHARE ROW EXCLUSIVE MODE;

ALTER TABLE private.document_versions
  ADD COLUMN visibility_class text,
  ADD COLUMN visibility_user_id uuid,
  ADD COLUMN visibility_workspace_id uuid,
  ADD CONSTRAINT document_versions_document_version_key UNIQUE (tenant_id, document_id, version_id);

UPDATE private.document_versions version
SET (visibility_class, visibility_user_id, visibility_workspace_id) =
    (source.visibility_class, source.visibility_user_id, source.visibility_workspace_id)
FROM private.evidence_objects source
WHERE (source.tenant_id, source.evidence_id) = (version.tenant_id, version.receipt_evidence_id);

ALTER TABLE private.document_versions ALTER COLUMN visibility_class SET NOT NULL;

CREATE FUNCTION private.document_version_identity() RETURNS trigger
LANGUAGE plpgsql SET search_path = pg_catalog AS $$
BEGIN
  IF TG_OP = 'INSERT' THEN
    SELECT visibility_class, visibility_user_id, visibility_workspace_id
      INTO STRICT NEW.visibility_class, NEW.visibility_user_id, NEW.visibility_workspace_id
      FROM private.evidence_objects
      WHERE (tenant_id, evidence_id) = (NEW.tenant_id, NEW.receipt_evidence_id)
      FOR SHARE;
  ELSIF (OLD.tenant_id, OLD.document_id, OLD.version_id, OLD.receipt_evidence_id)
        IS DISTINCT FROM (NEW.tenant_id, NEW.document_id, NEW.version_id, NEW.receipt_evidence_id)
    OR ((OLD.visibility_class, OLD.visibility_user_id, OLD.visibility_workspace_id)
        IS DISTINCT FROM (NEW.visibility_class, NEW.visibility_user_id, NEW.visibility_workspace_id)
        AND NOT (current_user = 'role_migration_owner' AND pg_trigger_depth() > 1)) THEN
    RAISE EXCEPTION 'document version identity and receipt visibility are fixed by the receipt'
      USING ERRCODE = '23514';
  END IF;
  RETURN NEW;
END
$$;
REVOKE ALL ON FUNCTION private.document_version_identity() FROM PUBLIC;
CREATE TRIGGER document_version_identity BEFORE INSERT OR UPDATE ON private.document_versions
  FOR EACH ROW EXECUTE FUNCTION private.document_version_identity();

CREATE POLICY document_versions_receipt_sync ON private.document_versions TO role_migration_owner
  USING (true) WITH CHECK (true);

CREATE FUNCTION private.sync_document_receipt_visibility() RETURNS trigger
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog SET humaux.tenant_id = '' AS $$
BEGIN
  PERFORM set_config('humaux.tenant_id', NEW.tenant_id::text, true);
  UPDATE private.document_versions
  SET (visibility_class, visibility_user_id, visibility_workspace_id) =
      (NEW.visibility_class, NEW.visibility_user_id, NEW.visibility_workspace_id)
  WHERE (tenant_id, receipt_evidence_id) = (NEW.tenant_id, NEW.evidence_id);
  RETURN NULL;
END
$$;
ALTER FUNCTION private.sync_document_receipt_visibility() OWNER TO role_migration_owner;
REVOKE ALL ON FUNCTION private.sync_document_receipt_visibility() FROM PUBLIC;
CREATE TRIGGER sync_document_receipt_visibility
  AFTER UPDATE OF visibility_class, visibility_user_id, visibility_workspace_id ON private.evidence_objects
  FOR EACH ROW WHEN (NEW.payload_sha256 IS NOT NULL AND OLD.evidence_kind = 'ARTIFACT'
    AND (OLD.visibility_class, OLD.visibility_user_id, OLD.visibility_workspace_id)
        IS DISTINCT FROM (NEW.visibility_class, NEW.visibility_user_id, NEW.visibility_workspace_id))
  EXECUTE FUNCTION private.sync_document_receipt_visibility();

ALTER TABLE private.document_receipts
  ADD CONSTRAINT document_receipts_original_verified_shape
    CHECK (NOT original_bytes_verified OR received_payload_kind = 'ORIGINAL_BYTES');

ALTER TABLE private.document_extractions
  DROP CONSTRAINT document_extractions_tenant_id_receipt_evidence_id_key,
  ADD COLUMN published boolean NOT NULL DEFAULT true,
  ADD COLUMN unit_outcomes jsonb NOT NULL DEFAULT '[]',
  ADD COLUMN scan_state text NOT NULL DEFAULT 'UNKNOWN',
  ADD COLUMN confidence_label text,
  ADD CONSTRAINT document_extractions_unit_outcomes_array CHECK (jsonb_typeof(unit_outcomes) = 'array'),
  ADD CONSTRAINT document_extractions_recipe_key
    UNIQUE (tenant_id, receipt_evidence_id, processor, processor_version, config_sha256),
  ADD CONSTRAINT document_extractions_observation_key UNIQUE (tenant_id, observation_id),
  ADD CONSTRAINT document_extractions_source_key UNIQUE (tenant_id, receipt_evidence_id, extraction_id);
CREATE UNIQUE INDEX document_extractions_one_published
  ON private.document_extractions (tenant_id, receipt_evidence_id) WHERE published;

ALTER TABLE private.document_nodes
  ADD COLUMN kind text NOT NULL DEFAULT 'PARAGRAPH',
  ADD COLUMN derivation text NOT NULL DEFAULT 'LEGACY_UNVERIFIED',
  ADD COLUMN start_cp bigint,
  ADD COLUMN end_cp bigint,
  ADD COLUMN anchor jsonb,
  ADD CONSTRAINT document_nodes_kind_check CHECK (kind IN (
    'SECTION', 'HEADING', 'PARAGRAPH', 'LIST_ITEM', 'TABLE', 'TABLE_CELL', 'FIGURE', 'CAPTION', 'FOOTNOTE',
    'CODE_BLOCK', 'BLOCK_QUOTE', 'FORMULA', 'UI_ELEMENT', 'TRANSCRIPT_SEGMENT', 'AUDIO_MISSING', 'UNIT_GAP')),
  ADD CONSTRAINT document_nodes_derivation_check CHECK (derivation IN (
    'LOCAL_TEXT', 'MODEL_VISIBLE_TEXT', 'MODEL_DESCRIPTION', 'MODEL_INFERENCE', 'LEGACY_UNVERIFIED')),
  ADD CONSTRAINT document_nodes_cp_check CHECK (
    (start_cp IS NULL AND end_cp IS NULL AND derivation = 'LEGACY_UNVERIFIED')
    OR (start_cp IS NOT NULL AND end_cp IS NOT NULL AND start_cp >= 0 AND end_cp - start_cp = char_length(body))),
  ADD CONSTRAINT document_nodes_anchor_check CHECK (anchor IS NULL OR (
    jsonb_typeof(anchor) = 'object' AND anchor ? 'kind' AND anchor->>'kind' IS NOT NULL
    AND anchor->>'kind' IN ('PDF', 'DOCX', 'PPTX', 'XLSX', 'EMAIL', 'ARCHIVE', 'AUDIO', 'IMAGE', 'TEXT_POSITION')));

WITH positions AS (
  SELECT tenant_id, extraction_id, ordinal,
    sum(char_length(body)) OVER (PARTITION BY tenant_id, extraction_id ORDER BY ordinal) AS end_cp,
    char_length(body) AS chars
  FROM private.document_nodes
)
UPDATE private.document_nodes node SET start_cp = pos.end_cp - pos.chars, end_cp = pos.end_cp
FROM positions pos
WHERE (node.tenant_id, node.extraction_id, node.ordinal) = (pos.tenant_id, pos.extraction_id, pos.ordinal);

CREATE TABLE private.document_state (
  tenant_id uuid NOT NULL,
  document_id uuid NOT NULL,
  document_kind text GENERATED ALWAYS AS ('DOCUMENT') STORED NOT NULL,
  scope_kind text NOT NULL CONSTRAINT document_state_scope_kind_check CHECK (scope_kind IN ('GLOBAL', 'PROJECT')),
  scope_project_id uuid,
  authority_state text NOT NULL CONSTRAINT document_state_authority_state_check
    CHECK (authority_state IN ('UNKNOWN', 'RESOLVED', 'CONFLICT')),
  head_version_id uuid,
  head_generation bigint NOT NULL DEFAULT 0 CHECK (head_generation >= 0),
  head_erased boolean NOT NULL DEFAULT false CHECK (NOT head_erased OR authority_state = 'UNKNOWN'),
  UNIQUE NULLS NOT DISTINCT (tenant_id, document_id, scope_project_id),
  CHECK ((scope_kind = 'GLOBAL') = (scope_project_id IS NULL)),
  CHECK ((authority_state = 'RESOLVED') = (head_version_id IS NOT NULL)),
  FOREIGN KEY (tenant_id, document_id, document_kind)
    REFERENCES private.subjects (tenant_id, subject_id, kind) ON DELETE CASCADE,
  FOREIGN KEY (tenant_id, scope_project_id)
    REFERENCES private.continuity_projects (tenant_id, project_id) ON DELETE CASCADE,
  FOREIGN KEY (tenant_id, document_id, head_version_id)
    REFERENCES private.document_versions (tenant_id, document_id, version_id)
);
CREATE INDEX document_state_head_idx ON private.document_state (tenant_id, document_id, head_version_id)
  WHERE head_version_id IS NOT NULL;
CREATE INDEX document_state_project_idx ON private.document_state (tenant_id, scope_project_id)
  WHERE scope_project_id IS NOT NULL;

CREATE TABLE private.document_adoptions (
  tenant_id uuid NOT NULL,
  adoption_id uuid NOT NULL DEFAULT uuidv7(),
  document_id uuid NOT NULL,
  scope_kind text NOT NULL CONSTRAINT document_adoptions_scope_kind_check CHECK (scope_kind IN ('GLOBAL', 'PROJECT')),
  scope_project_id uuid,
  version_id uuid NOT NULL,
  basis_evidence_id uuid NOT NULL,
  decided_by text NOT NULL CHECK (decided_by ~
    '^(rule:[a-z0-9_]+@[0-9]+|principal:[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12})$'),
  expected_generation bigint NOT NULL CHECK (expected_generation >= 0),
  recorded_at timestamptz NOT NULL DEFAULT clock_timestamp(),
  PRIMARY KEY (tenant_id, adoption_id),
  UNIQUE NULLS NOT DISTINCT (tenant_id, document_id, scope_project_id, expected_generation),
  CHECK ((scope_kind = 'GLOBAL') = (scope_project_id IS NULL)),
  FOREIGN KEY (tenant_id, scope_project_id)
    REFERENCES private.continuity_projects (tenant_id, project_id) ON DELETE CASCADE,
  FOREIGN KEY (tenant_id, document_id, version_id)
    REFERENCES private.document_versions (tenant_id, document_id, version_id) ON DELETE CASCADE,
  FOREIGN KEY (tenant_id, basis_evidence_id)
    REFERENCES private.evidence_objects (tenant_id, evidence_id) ON DELETE CASCADE
);
CREATE INDEX document_adoptions_version_idx ON private.document_adoptions (tenant_id, document_id, version_id);
CREATE INDEX document_adoptions_basis_idx ON private.document_adoptions (tenant_id, basis_evidence_id);
CREATE INDEX document_adoptions_project_idx ON private.document_adoptions (tenant_id, scope_project_id)
  WHERE scope_project_id IS NOT NULL;

CREATE TABLE private.memory_source_spans (
  tenant_id uuid NOT NULL,
  memory_id uuid NOT NULL,
  evidence_id uuid NOT NULL,
  extraction_id uuid NOT NULL,
  evidence_role text NOT NULL DEFAULT 'PRIMARY',
  ordinal integer NOT NULL CHECK (ordinal >= 0),
  start_cp bigint NOT NULL CHECK (start_cp >= 0),
  end_cp bigint NOT NULL CHECK (end_cp > start_cp),
  exact_sha256 bytea NOT NULL CHECK (octet_length(exact_sha256) = 32),
  prefix text,
  suffix text,
  PRIMARY KEY (tenant_id, memory_id, ordinal),
  FOREIGN KEY (tenant_id, memory_id)
    REFERENCES private.memory_records (tenant_id, memory_id) ON DELETE CASCADE,
  FOREIGN KEY (tenant_id, evidence_id, extraction_id)
    REFERENCES private.document_extractions (tenant_id, receipt_evidence_id, extraction_id) ON DELETE CASCADE,
  CONSTRAINT memory_source_spans_provenance FOREIGN KEY (memory_id, evidence_id, evidence_role)
    REFERENCES private.memory_evidence (memory_id, evidence_id, role) ON DELETE CASCADE DEFERRABLE INITIALLY DEFERRED
);
CREATE INDEX memory_source_spans_extraction_idx
  ON private.memory_source_spans (tenant_id, evidence_id, extraction_id);
CREATE INDEX memory_source_spans_provenance_idx
  ON private.memory_source_spans (memory_id, evidence_id, evidence_role);

CREATE FUNCTION private.reject_document_history_update() RETURNS trigger
LANGUAGE plpgsql SET search_path = pg_catalog AS $$
BEGIN
  RAISE EXCEPTION '% records are immutable', TG_TABLE_NAME USING ERRCODE = '23514';
END
$$;
REVOKE ALL ON FUNCTION private.reject_document_history_update() FROM PUBLIC;
CREATE TRIGGER document_receipts_immutable BEFORE UPDATE ON private.document_receipts
  FOR EACH ROW EXECUTE FUNCTION private.reject_document_history_update();
CREATE TRIGGER document_extractions_immutable BEFORE UPDATE ON private.document_extractions
  FOR EACH ROW EXECUTE FUNCTION private.reject_document_history_update();
CREATE TRIGGER document_adoptions_immutable BEFORE UPDATE ON private.document_adoptions
  FOR EACH ROW EXECUTE FUNCTION private.reject_document_history_update();

ALTER TABLE private.document_state OWNER TO role_migration_owner;
REVOKE ALL ON private.document_state
  FROM PUBLIC, role_gateway, role_private_worker, role_consolidation_worker, role_public_worker,
       role_retrieval_worker, role_batch_issuer, role_maintenance, role_admin;
GRANT SELECT ON private.document_state TO role_gateway;
ALTER TABLE private.document_state ENABLE ROW LEVEL SECURITY;
ALTER TABLE private.document_state FORCE ROW LEVEL SECURITY;
CREATE POLICY document_state_tenant ON private.document_state AS RESTRICTIVE
  USING (tenant_id = NULLIF(current_setting('humaux.tenant_id', true), '')::uuid)
  WITH CHECK (tenant_id = NULLIF(current_setting('humaux.tenant_id', true), '')::uuid);

ALTER TABLE private.document_adoptions OWNER TO role_migration_owner;
REVOKE ALL ON private.document_adoptions
  FROM PUBLIC, role_gateway, role_private_worker, role_consolidation_worker, role_public_worker,
       role_retrieval_worker, role_batch_issuer, role_maintenance, role_admin;
GRANT SELECT ON private.document_adoptions TO role_gateway;
ALTER TABLE private.document_adoptions ENABLE ROW LEVEL SECURITY;
ALTER TABLE private.document_adoptions FORCE ROW LEVEL SECURITY;
CREATE POLICY document_adoptions_tenant ON private.document_adoptions AS RESTRICTIVE
  USING (tenant_id = NULLIF(current_setting('humaux.tenant_id', true), '')::uuid)
  WITH CHECK (tenant_id = NULLIF(current_setting('humaux.tenant_id', true), '')::uuid);

ALTER TABLE private.memory_source_spans OWNER TO role_migration_owner;
REVOKE ALL ON private.memory_source_spans
  FROM PUBLIC, role_gateway, role_private_worker, role_consolidation_worker, role_public_worker,
       role_retrieval_worker, role_batch_issuer, role_maintenance, role_admin;
GRANT SELECT ON private.memory_source_spans TO role_gateway;
ALTER TABLE private.memory_source_spans ENABLE ROW LEVEL SECURITY;
ALTER TABLE private.memory_source_spans FORCE ROW LEVEL SECURITY;
CREATE POLICY memory_source_spans_tenant ON private.memory_source_spans AS RESTRICTIVE
  USING (tenant_id = NULLIF(current_setting('humaux.tenant_id', true), '')::uuid)
  WITH CHECK (tenant_id = NULLIF(current_setting('humaux.tenant_id', true), '')::uuid);

CREATE POLICY document_state_read ON private.document_state FOR SELECT TO role_gateway USING (
  -- An erased head keeps its CAS fence without exposing its generation through another version.
  NOT head_erased
  AND EXISTS (SELECT FROM private.document_versions version
    WHERE (version.tenant_id, version.document_id) = (document_state.tenant_id, document_state.document_id)
      AND (head_version_id IS NULL OR version.version_id = head_version_id))
  AND (scope_project_id IS NULL OR private.declared_project_visible(
    tenant_id, scope_project_id, ARRAY(SELECT membership.workspace_id FROM control.workspace_memberships membership
      WHERE membership.tenant_id = document_state.tenant_id AND membership.state = 'ACTIVE'
        AND membership.user_id = NULLIF(current_setting('humaux.user_id', true), '')::uuid)))
);
CREATE POLICY document_adoptions_read ON private.document_adoptions FOR SELECT TO role_gateway USING (
  EXISTS (SELECT FROM private.document_versions version
    WHERE (version.tenant_id, version.document_id, version.version_id) =
          (document_adoptions.tenant_id, document_adoptions.document_id, document_adoptions.version_id))
  AND EXISTS (SELECT FROM private.evidence_objects basis
    WHERE (basis.tenant_id, basis.evidence_id) = (document_adoptions.tenant_id, document_adoptions.basis_evidence_id)
      AND basis.data_class <> 'SECRET_MATERIAL'
      AND NOT EXISTS (SELECT FROM ops.outbox event
        JOIN projection.stream_log stream USING (tenant_id, commit_seq)
        WHERE (event.tenant_id, event.evidence_id) = (basis.tenant_id, basis.evidence_id) AND stream.state = 'TOMBSTONED'))
  AND (scope_project_id IS NULL OR private.declared_project_visible(
    tenant_id, scope_project_id, ARRAY(SELECT membership.workspace_id FROM control.workspace_memberships membership
      WHERE membership.tenant_id = document_adoptions.tenant_id AND membership.state = 'ACTIVE'
        AND membership.user_id = NULLIF(current_setting('humaux.user_id', true), '')::uuid)))
);
CREATE POLICY memory_source_spans_read ON private.memory_source_spans FOR SELECT TO role_gateway USING (
  EXISTS (SELECT FROM private.memory_records memory
    WHERE (memory.tenant_id, memory.memory_id) = (memory_source_spans.tenant_id, memory_source_spans.memory_id))
  AND EXISTS (SELECT FROM private.document_extractions extraction
    WHERE (extraction.tenant_id, extraction.receipt_evidence_id, extraction.extraction_id) =
          (memory_source_spans.tenant_id, memory_source_spans.evidence_id, memory_source_spans.extraction_id))
);

CREATE POLICY document_state_head_erasure ON private.document_state TO role_migration_owner
  USING (true) WITH CHECK (true);

CREATE FUNCTION private.clear_erased_document_head() RETURNS trigger
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog SET humaux.tenant_id = '' AS $$
BEGIN
  PERFORM set_config('humaux.tenant_id', OLD.tenant_id::text, true);
  UPDATE private.document_state
  SET head_version_id = NULL, authority_state = 'UNKNOWN', head_generation = head_generation + 1, head_erased = true
  WHERE (tenant_id, document_id, head_version_id) = (OLD.tenant_id, OLD.document_id, OLD.version_id);
  RETURN OLD;
END
$$;
ALTER FUNCTION private.clear_erased_document_head() OWNER TO role_migration_owner;
REVOKE ALL ON FUNCTION private.clear_erased_document_head() FROM PUBLIC;
CREATE TRIGGER clear_erased_document_head BEFORE DELETE ON private.document_versions
  FOR EACH ROW EXECUTE FUNCTION private.clear_erased_document_head();
