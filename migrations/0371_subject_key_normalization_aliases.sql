-- ADR-0145 D2–D4 / M28-A1a: subject-key equality, alias candidates, resolution
-- ledger, and evidence mentions. DOCUMENT merge exclusions from 0345/0348 stay.
-- CRM writers still persist the caller key bytes, including the G-M28-5 fixture
-- " CRM-α:427 " and mixed-case ids such as CRM-1001. normalize_subject_key
-- therefore returns the CRM value unchanged and the CHECK only requires that
-- stored bytes already equal that function plus a non-empty value.

CREATE EXTENSION IF NOT EXISTS pg_trgm;

CREATE OR REPLACE FUNCTION private.normalize_subject_key(p_key_kind text, p_key_value text)
RETURNS text
LANGUAGE sql
IMMUTABLE
STRICT
AS $$
  SELECT CASE p_key_kind
    WHEN 'CRM' THEN p_key_value
    ELSE NULL
  END
$$;

ALTER FUNCTION private.normalize_subject_key(text, text) OWNER TO role_migration_owner;
REVOKE ALL ON FUNCTION private.normalize_subject_key(text, text) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION private.normalize_subject_key(text, text)
  TO role_gateway, role_private_worker;

COMMENT ON FUNCTION private.normalize_subject_key(text, text) IS
  'ADR-0145 D2: IMMUTABLE CRM key canonical form. Current writers store the caller bytes, so CRM returns p_key_value unchanged. Unknown kinds return NULL and fail the subject_keys CHECK.';

ALTER TABLE private.subject_keys
  ADD CONSTRAINT subject_keys_normalized_check
  CHECK (
    key_value = private.normalize_subject_key(key_kind, key_value)
    AND char_length(key_value) > 0
  ) NOT VALID;

ALTER TABLE private.subject_keys VALIDATE CONSTRAINT subject_keys_normalized_check;

CREATE TABLE private.subject_aliases (
  alias_id uuid PRIMARY KEY DEFAULT uuidv7(),
  tenant_id uuid NOT NULL,
  subject_id uuid NOT NULL,
  alias_text text NOT NULL,
  normalized_alias text NOT NULL,
  language_tag text NOT NULL DEFAULT 'und',
  author_or_rule_version text NOT NULL,
  evidence_id uuid NOT NULL,
  created_at timestamptz NOT NULL DEFAULT now(),
  CONSTRAINT subject_aliases_alias_text_present CHECK (char_length(btrim(alias_text)) > 0),
  CONSTRAINT subject_aliases_normalized_alias_check
    CHECK (normalized_alias = lower(btrim(alias_text))),
  CONSTRAINT subject_aliases_language_tag_present CHECK (char_length(btrim(language_tag)) > 0),
  CONSTRAINT subject_aliases_author_present CHECK (char_length(btrim(author_or_rule_version)) > 0),
  CONSTRAINT subject_aliases_subject_norm_lang_key
    UNIQUE (tenant_id, subject_id, normalized_alias, language_tag),
  CONSTRAINT subject_aliases_subject_fkey
    FOREIGN KEY (tenant_id, subject_id) REFERENCES private.subjects (tenant_id, subject_id),
  CONSTRAINT subject_aliases_evidence_fkey
    FOREIGN KEY (tenant_id, evidence_id) REFERENCES private.evidence_objects (tenant_id, evidence_id)
);

CREATE INDEX subject_aliases_norm_trgm_idx
  ON private.subject_aliases USING gin (normalized_alias gin_trgm_ops);
CREATE INDEX subject_aliases_tenant_subject_idx
  ON private.subject_aliases (tenant_id, subject_id);

CREATE TABLE private.subject_resolution_events (
  resolution_event_id uuid PRIMARY KEY DEFAULT uuidv7(),
  tenant_id uuid NOT NULL,
  event_kind text NOT NULL,
  source_subject_id uuid NOT NULL,
  target_subject_id uuid,
  idempotency_key text NOT NULL,
  manifest_sha256 bytea NOT NULL,
  evidence_id uuid NOT NULL,
  created_at timestamptz NOT NULL DEFAULT now(),
  CONSTRAINT subject_resolution_events_kind_check
    CHECK (event_kind IN ('MERGE', 'UNMERGE', 'KEY_LINK', 'ALIAS_ADD')),
  CONSTRAINT subject_resolution_events_idempotency_present
    CHECK (char_length(btrim(idempotency_key)) > 0),
  CONSTRAINT subject_resolution_events_manifest_sha256_len
    CHECK (octet_length(manifest_sha256) = 32),
  CONSTRAINT subject_resolution_events_merge_target
    CHECK (event_kind NOT IN ('MERGE', 'UNMERGE') OR target_subject_id IS NOT NULL),
  CONSTRAINT subject_resolution_events_tenant_idempotency_key
    UNIQUE (tenant_id, idempotency_key),
  CONSTRAINT subject_resolution_events_source_fkey
    FOREIGN KEY (tenant_id, source_subject_id) REFERENCES private.subjects (tenant_id, subject_id),
  CONSTRAINT subject_resolution_events_target_fkey
    FOREIGN KEY (tenant_id, target_subject_id) REFERENCES private.subjects (tenant_id, subject_id),
  CONSTRAINT subject_resolution_events_evidence_fkey
    FOREIGN KEY (tenant_id, evidence_id) REFERENCES private.evidence_objects (tenant_id, evidence_id)
);

CREATE TABLE private.evidence_mentions (
  mention_id uuid PRIMARY KEY DEFAULT uuidv7(),
  tenant_id uuid NOT NULL,
  evidence_id uuid NOT NULL,
  payload_sha256 bytea NOT NULL,
  byte_start integer NOT NULL,
  byte_end integer NOT NULL,
  normalized_surface text NOT NULL,
  subject_id uuid,
  rule_version text NOT NULL,
  resolution_status text NOT NULL,
  created_at timestamptz NOT NULL DEFAULT now(),
  CONSTRAINT evidence_mentions_status_check
    CHECK (resolution_status IN ('RESOLVED', 'UNRESOLVED', 'NO_ENTITY', 'FAILED')),
  CONSTRAINT evidence_mentions_payload_sha256_len CHECK (octet_length(payload_sha256) = 32),
  CONSTRAINT evidence_mentions_byte_span CHECK (byte_start >= 0 AND byte_end > byte_start),
  CONSTRAINT evidence_mentions_surface_present CHECK (char_length(btrim(normalized_surface)) > 0),
  CONSTRAINT evidence_mentions_rule_version_present CHECK (char_length(btrim(rule_version)) > 0),
  CONSTRAINT evidence_mentions_resolved_subject
    CHECK ((resolution_status = 'RESOLVED') = (subject_id IS NOT NULL)),
  CONSTRAINT evidence_mentions_evidence_fkey
    FOREIGN KEY (tenant_id, evidence_id) REFERENCES private.evidence_objects (tenant_id, evidence_id),
  CONSTRAINT evidence_mentions_subject_fkey
    FOREIGN KEY (tenant_id, subject_id) REFERENCES private.subjects (tenant_id, subject_id)
);

CREATE FUNCTION private.reject_subject_graph_mutation() RETURNS trigger
LANGUAGE plpgsql SET search_path = pg_catalog AS $$
BEGIN
  RAISE EXCEPTION '% is immutable', TG_TABLE_NAME USING ERRCODE = '23514';
END;
$$;

CREATE FUNCTION private.guard_subject_resolution_event() RETURNS trigger
LANGUAGE plpgsql SET search_path = pg_catalog, private AS $$
DECLARE
  source_kind text;
  target_kind text;
BEGIN
  IF TG_OP <> 'INSERT' THEN
    RAISE EXCEPTION 'private.subject_resolution_events is immutable' USING ERRCODE = '23514';
  END IF;
  IF NEW.event_kind IN ('MERGE', 'UNMERGE') THEN
    SELECT s.kind INTO source_kind
      FROM private.subjects s
     WHERE s.tenant_id = NEW.tenant_id AND s.subject_id = NEW.source_subject_id;
    SELECT s.kind INTO target_kind
      FROM private.subjects s
     WHERE s.tenant_id = NEW.tenant_id AND s.subject_id = NEW.target_subject_id;
    IF source_kind = 'DOCUMENT' OR target_kind = 'DOCUMENT' THEN
      RAISE EXCEPTION 'DOCUMENT subjects cannot MERGE or UNMERGE' USING ERRCODE = '23514';
    END IF;
  END IF;
  RETURN NEW;
END;
$$;

CREATE FUNCTION private.guard_evidence_mention_insert() RETURNS trigger
LANGUAGE plpgsql SET search_path = pg_catalog, private AS $$
DECLARE
  expected bytea;
BEGIN
  IF TG_OP <> 'INSERT' THEN
    RAISE EXCEPTION 'private.evidence_mentions is immutable' USING ERRCODE = '23514';
  END IF;
  SELECT e.payload_sha256 INTO expected
    FROM private.evidence_objects e
   WHERE e.tenant_id = NEW.tenant_id AND e.evidence_id = NEW.evidence_id;
  IF expected IS NULL OR NEW.payload_sha256 IS DISTINCT FROM expected THEN
    RAISE EXCEPTION 'evidence_mentions payload_sha256 must match evidence_objects'
      USING ERRCODE = '23514';
  END IF;
  RETURN NEW;
END;
$$;

ALTER FUNCTION private.reject_subject_graph_mutation() OWNER TO role_migration_owner;
ALTER FUNCTION private.guard_subject_resolution_event() OWNER TO role_migration_owner;
ALTER FUNCTION private.guard_evidence_mention_insert() OWNER TO role_migration_owner;
REVOKE ALL ON FUNCTION private.reject_subject_graph_mutation() FROM PUBLIC;
REVOKE ALL ON FUNCTION private.guard_subject_resolution_event() FROM PUBLIC;
REVOKE ALL ON FUNCTION private.guard_evidence_mention_insert() FROM PUBLIC;

CREATE TRIGGER subject_aliases_immutable
  BEFORE UPDATE OR DELETE ON private.subject_aliases
  FOR EACH ROW EXECUTE FUNCTION private.reject_subject_graph_mutation();
CREATE TRIGGER subject_aliases_immutable_truncate
  BEFORE TRUNCATE ON private.subject_aliases
  FOR EACH STATEMENT EXECUTE FUNCTION private.reject_subject_graph_mutation();

CREATE TRIGGER subject_resolution_events_guard
  BEFORE INSERT OR UPDATE OR DELETE ON private.subject_resolution_events
  FOR EACH ROW EXECUTE FUNCTION private.guard_subject_resolution_event();
CREATE TRIGGER subject_resolution_events_immutable_truncate
  BEFORE TRUNCATE ON private.subject_resolution_events
  FOR EACH STATEMENT EXECUTE FUNCTION private.reject_subject_graph_mutation();

CREATE TRIGGER evidence_mentions_insert_guard
  BEFORE INSERT ON private.evidence_mentions
  FOR EACH ROW EXECUTE FUNCTION private.guard_evidence_mention_insert();
CREATE TRIGGER evidence_mentions_immutable
  BEFORE UPDATE OR DELETE ON private.evidence_mentions
  FOR EACH ROW EXECUTE FUNCTION private.reject_subject_graph_mutation();
CREATE TRIGGER evidence_mentions_immutable_truncate
  BEFORE TRUNCATE ON private.evidence_mentions
  FOR EACH STATEMENT EXECUTE FUNCTION private.reject_subject_graph_mutation();

ALTER TABLE private.subject_aliases OWNER TO role_migration_owner;
ALTER TABLE private.subject_resolution_events OWNER TO role_migration_owner;
ALTER TABLE private.evidence_mentions OWNER TO role_migration_owner;

ALTER TABLE private.subject_aliases ENABLE ROW LEVEL SECURITY;
ALTER TABLE private.subject_aliases FORCE ROW LEVEL SECURITY;
ALTER TABLE private.subject_resolution_events ENABLE ROW LEVEL SECURITY;
ALTER TABLE private.subject_resolution_events FORCE ROW LEVEL SECURITY;
ALTER TABLE private.evidence_mentions ENABLE ROW LEVEL SECURITY;
ALTER TABLE private.evidence_mentions FORCE ROW LEVEL SECURITY;

CREATE POLICY tenant_isolation ON private.subject_aliases
  USING (tenant_id = NULLIF(current_setting('humaux.tenant_id', true), '')::uuid)
  WITH CHECK (tenant_id = NULLIF(current_setting('humaux.tenant_id', true), '')::uuid);
CREATE POLICY tenant_isolation ON private.subject_resolution_events
  USING (tenant_id = NULLIF(current_setting('humaux.tenant_id', true), '')::uuid)
  WITH CHECK (tenant_id = NULLIF(current_setting('humaux.tenant_id', true), '')::uuid);
CREATE POLICY tenant_isolation ON private.evidence_mentions
  USING (tenant_id = NULLIF(current_setting('humaux.tenant_id', true), '')::uuid)
  WITH CHECK (tenant_id = NULLIF(current_setting('humaux.tenant_id', true), '')::uuid);

REVOKE ALL ON private.subject_aliases, private.subject_resolution_events, private.evidence_mentions
  FROM PUBLIC, role_gateway, role_private_worker, role_consolidation_worker, role_public_worker,
       role_retrieval_worker, role_batch_issuer, role_maintenance, role_admin;

GRANT SELECT, INSERT ON private.subject_aliases TO role_gateway, role_private_worker;
GRANT SELECT ON private.subject_aliases
  TO role_consolidation_worker, role_retrieval_worker, role_maintenance;
GRANT SELECT, INSERT ON private.subject_resolution_events TO role_gateway;
GRANT SELECT ON private.subject_resolution_events
  TO role_private_worker, role_consolidation_worker, role_retrieval_worker, role_maintenance;
GRANT SELECT, INSERT ON private.evidence_mentions TO role_gateway, role_private_worker;
GRANT SELECT ON private.evidence_mentions
  TO role_consolidation_worker, role_retrieval_worker, role_maintenance;

COMMENT ON TABLE private.subject_aliases IS
  'ADR-0145 D3: evidence-backed alias candidates. Homonyms are allowed; uniqueness is per subject, normalized alias, and language. KNOWLEDGE backup.';
COMMENT ON TABLE private.subject_resolution_events IS
  'ADR-0145 D3: append-only MERGE/UNMERGE/KEY_LINK/ALIAS_ADD ledger with tenant idempotency. DOCUMENT subjects stay excluded from MERGE and UNMERGE. KNOWLEDGE backup.';
COMMENT ON TABLE private.evidence_mentions IS
  'ADR-0145 D4: half-open byte mentions bound to immutable evidence payload_sha256. Mentions are not graph edges. KNOWLEDGE backup.';
