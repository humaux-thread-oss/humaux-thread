CREATE TABLE private.upload_sessions (
  tenant_id uuid NOT NULL,
  session_id uuid NOT NULL DEFAULT uuidv7(),
  owner_user_id uuid NOT NULL,
  state text NOT NULL DEFAULT 'PENDING' CHECK (state IN (
    'PENDING', 'ACCEPTED', 'PROCESSING', 'PUBLISHED', 'PARTIAL_ACCEPTED', 'WAITING', 'REJECTED', 'EXPIRED'
  )),
  received_at timestamptz NOT NULL,
  deadline_at timestamptz NOT NULL,
  review_window boolean NOT NULL DEFAULT false,
  content_sha256 bytea CHECK (octet_length(content_sha256) = 32),
  nonce uuid,
  media_kind text CHECK (media_kind IN (
    'IMAGE', 'PDF', 'DOCX', 'PPTX', 'XLSX', 'EMAIL', 'AUDIO', 'ZIP', 'MARKDOWN', 'TEXT'
  )),
  visibility_class text NOT NULL CHECK (visibility_class IN ('USER_PRIVATE','WORKSPACE_SHARED','TENANT_SHARED')),
  visibility_workspace_id uuid,
  PRIMARY KEY (tenant_id, session_id),
  FOREIGN KEY (tenant_id, owner_user_id) REFERENCES control.memberships (tenant_id, user_id),
  FOREIGN KEY (tenant_id, visibility_workspace_id) REFERENCES control.workspaces (tenant_id, workspace_id),
  CONSTRAINT upload_session_deadline CHECK (
    isfinite(received_at) AND isfinite(deadline_at)
    AND deadline_at <= received_at + interval '168 hours'
    AND deadline_at = received_at + CASE WHEN review_window THEN interval '72 hours' ELSE interval '24 hours' END
  ),
  CONSTRAINT upload_session_workspace_shape CHECK (
    (visibility_class = 'WORKSPACE_SHARED') = (visibility_workspace_id IS NOT NULL)
  ),
  CONSTRAINT upload_session_classified CHECK (
    media_kind IS NOT NULL OR state IN ('PENDING', 'REJECTED', 'EXPIRED')
  ),
  CONSTRAINT upload_session_image_private CHECK (media_kind <> 'IMAGE' OR visibility_class = 'USER_PRIVATE'),
  CONSTRAINT upload_session_hash_nonce CHECK (
    nonce IS NOT NULL OR (content_sha256 IS NULL AND state IN ('PUBLISHED','PARTIAL_ACCEPTED','REJECTED','EXPIRED'))
  )
);
CREATE INDEX upload_sessions_deadline_idx ON private.upload_sessions (deadline_at);
ALTER TABLE private.upload_sessions OWNER TO role_migration_owner;
ALTER TABLE private.upload_sessions ENABLE ROW LEVEL SECURITY;
ALTER TABLE private.upload_sessions FORCE ROW LEVEL SECURITY;
CREATE POLICY upload_sessions_owner ON private.upload_sessions TO role_gateway, role_private_worker
  USING (
    tenant_id = NULLIF(current_setting('humaux.tenant_id', true), '')::uuid
    AND owner_user_id = NULLIF(current_setting('humaux.user_id', true), '')::uuid
    AND EXISTS (SELECT FROM control.memberships AS member
                WHERE (member.tenant_id, member.user_id) = (upload_sessions.tenant_id, upload_sessions.owner_user_id)
                  AND member.state = 'ACTIVE')
    AND (visibility_workspace_id IS NULL OR EXISTS (
      SELECT FROM control.workspace_memberships AS member
      WHERE (member.tenant_id, member.workspace_id, member.user_id) =
        (upload_sessions.tenant_id, upload_sessions.visibility_workspace_id, upload_sessions.owner_user_id)
        AND member.state = 'ACTIVE'))
  )
  WITH CHECK (
    tenant_id = NULLIF(current_setting('humaux.tenant_id', true), '')::uuid
    AND owner_user_id = NULLIF(current_setting('humaux.user_id', true), '')::uuid
    AND EXISTS (SELECT FROM control.memberships AS member
                WHERE (member.tenant_id, member.user_id) = (upload_sessions.tenant_id, upload_sessions.owner_user_id)
                  AND member.state = 'ACTIVE')
    AND (visibility_workspace_id IS NULL OR EXISTS (
      SELECT FROM control.workspace_memberships AS member
      WHERE (member.tenant_id, member.workspace_id, member.user_id) =
        (upload_sessions.tenant_id, upload_sessions.visibility_workspace_id, upload_sessions.owner_user_id)
        AND member.state = 'ACTIVE'))
  );

CREATE FUNCTION private.enforce_upload_session_identity() RETURNS trigger
LANGUAGE plpgsql SET search_path = pg_catalog AS $$
BEGIN
  IF TG_OP = 'INSERT' THEN
    IF NEW.state <> 'PENDING' OR NEW.received_at > statement_timestamp() OR NEW.nonce IS NULL THEN
      RAISE EXCEPTION 'upload session must begin pending with a received time and nonce'
        USING ERRCODE = '23514', CONSTRAINT = 'upload_session_initial_state';
    END IF;
  ELSIF (NEW.tenant_id, NEW.session_id, NEW.owner_user_id, NEW.received_at, NEW.deadline_at,
      NEW.review_window, NEW.visibility_class, NEW.visibility_workspace_id)
      IS DISTINCT FROM
     (OLD.tenant_id, OLD.session_id, OLD.owner_user_id, OLD.received_at, OLD.deadline_at,
      OLD.review_window, OLD.visibility_class, OLD.visibility_workspace_id)
     OR (OLD.media_kind IS NOT NULL AND NEW.media_kind IS DISTINCT FROM OLD.media_kind)
     OR (NEW.nonce IS NOT NULL AND NEW.nonce IS DISTINCT FROM OLD.nonce)
     OR (OLD.content_sha256 IS NOT NULL AND NEW.content_sha256 IS NOT NULL
         AND NEW.content_sha256 IS DISTINCT FROM OLD.content_sha256) THEN
    RAISE EXCEPTION 'upload session identity is immutable'
      USING ERRCODE = '23514', CONSTRAINT = 'upload_session_identity_immutable';
  END IF;
  IF TG_OP = 'UPDATE' AND NEW.state IS DISTINCT FROM OLD.state
     AND NEW.state IN ('ACCEPTED', 'PROCESSING', 'PUBLISHED', 'PARTIAL_ACCEPTED', 'WAITING')
     AND NEW.deadline_at <= statement_timestamp() THEN
    RAISE EXCEPTION 'upload session has reached its deadline'
      USING ERRCODE = '23514', CONSTRAINT = 'upload_session_live_deadline';
  END IF;
  RETURN NEW;
END
$$;
ALTER FUNCTION private.enforce_upload_session_identity() OWNER TO role_migration_owner;
CREATE TRIGGER upload_session_identity BEFORE INSERT OR UPDATE ON private.upload_sessions
FOR EACH ROW EXECUTE FUNCTION private.enforce_upload_session_identity();

-- Evidence is created at publish. Before publish the session is the artifact identity.
-- Fingerprint sha256(nonce || unit bytes); removal of the live nonce also ends retry matching.
CREATE TABLE private.artifact_poison (
  tenant_id uuid NOT NULL,
  artifact_id uuid NOT NULL,
  sha256 bytea NOT NULL CHECK (octet_length(sha256) = 32),
  parser_version text NOT NULL CHECK (btrim(parser_version) <> ''),
  limit_hit text NOT NULL CHECK (btrim(limit_hit) <> ''),
  at timestamptz NOT NULL DEFAULT now(),
  PRIMARY KEY (tenant_id, artifact_id, sha256, parser_version),
  FOREIGN KEY (tenant_id, artifact_id) REFERENCES private.upload_sessions (tenant_id, session_id) ON DELETE CASCADE
);
ALTER TABLE private.artifact_poison OWNER TO role_migration_owner;
ALTER TABLE private.artifact_poison ENABLE ROW LEVEL SECURITY;
ALTER TABLE private.artifact_poison FORCE ROW LEVEL SECURITY;
CREATE POLICY artifact_poison_session ON private.artifact_poison TO role_private_worker
  USING (
    tenant_id = NULLIF(current_setting('humaux.tenant_id', true), '')::uuid
    AND EXISTS (SELECT FROM private.upload_sessions AS session
                WHERE (session.tenant_id, session.session_id) = (artifact_poison.tenant_id, artifact_poison.artifact_id)
                  AND session.nonce IS NOT NULL AND session.deadline_at > statement_timestamp())
  )
  WITH CHECK (
    tenant_id = NULLIF(current_setting('humaux.tenant_id', true), '')::uuid
    AND EXISTS (SELECT FROM private.upload_sessions AS session
                WHERE (session.tenant_id, session.session_id) = (artifact_poison.tenant_id, artifact_poison.artifact_id)
                  AND session.nonce IS NOT NULL AND session.deadline_at > statement_timestamp())
  );

CREATE POLICY artifact_poison_no_update ON private.artifact_poison AS RESTRICTIVE
  FOR UPDATE TO role_private_worker USING (false);

ALTER TABLE control.user_reasoning_profiles
  DROP CONSTRAINT user_reasoning_profiles_capabilities_known,
  ADD CONSTRAINT user_reasoning_profiles_capabilities_known CHECK (
    cardinality(capabilities) > 0
    AND capabilities <@ ARRAY['TEXT', 'VISION', 'STRUCTURED_OUTPUT', 'TOKEN_USAGE', 'TOOL_CALLS',
                              'REASONING_SPLIT', 'JSON_OBJECT', 'AUDIO_IN', 'PDF_IN']::text[]
  ),
  ADD CONSTRAINT user_reasoning_profiles_tenant_profile_key UNIQUE (tenant_id, profile_id);

-- 0048 stores a version but has no guard against editing the binding in place.
CREATE FUNCTION control.guard_document_probe_profile_version() RETURNS trigger
LANGUAGE plpgsql SET search_path = pg_catalog AS $$
BEGIN
  IF NEW.profile_version < OLD.profile_version
     OR (NEW.profile_version = OLD.profile_version
         AND (NEW.user_id, NEW.provider_id, NEW.model_id, NEW.credential_ref,
              NEW.processing_region, NEW.custom_endpoint_policy, NEW.capabilities)
             IS DISTINCT FROM
             (OLD.user_id, OLD.provider_id, OLD.model_id, OLD.credential_ref,
              OLD.processing_region, OLD.custom_endpoint_policy, OLD.capabilities)) THEN
    RAISE EXCEPTION 'profile binding changes require a newer probe version'
      USING ERRCODE = '23514', CONSTRAINT = 'document_probe_profile_version';
  END IF;
  RETURN NEW;
END
$$;
ALTER FUNCTION control.guard_document_probe_profile_version() OWNER TO role_migration_owner;
CREATE TRIGGER document_probe_profile_version BEFORE UPDATE ON control.user_reasoning_profiles
FOR EACH ROW EXECUTE FUNCTION control.guard_document_probe_profile_version();

CREATE TABLE control.reasoning_capability_probes (
  tenant_id uuid NOT NULL,
  profile_id uuid NOT NULL,
  profile_version bigint NOT NULL CHECK (profile_version > 0),
  adapter_version text NOT NULL CHECK (btrim(adapter_version) <> ''),
  modality text NOT NULL CHECK (modality IN ('IMAGE','PDF','AUDIO')),
  level text NOT NULL CHECK (level IN ('DOCUMENTED','PROBED','LIMIT_CHECKED')),
  result text NOT NULL CHECK (result IN ('OK','UNSUPPORTED','UNKNOWN')),
  limits jsonb NOT NULL DEFAULT '{}' CHECK (jsonb_typeof(limits) = 'object'),
  probed_at timestamptz NOT NULL DEFAULT now(),
  PRIMARY KEY (tenant_id, profile_id, profile_version, adapter_version, modality, level),
  FOREIGN KEY (tenant_id, profile_id) REFERENCES control.user_reasoning_profiles (tenant_id, profile_id) ON DELETE CASCADE
);
ALTER TABLE control.reasoning_capability_probes OWNER TO role_migration_owner;
ALTER TABLE control.reasoning_capability_probes ENABLE ROW LEVEL SECURITY;
ALTER TABLE control.reasoning_capability_probes FORCE ROW LEVEL SECURITY;
CREATE POLICY reasoning_capability_probes_profile ON control.reasoning_capability_probes TO role_private_worker
  USING (
    tenant_id = NULLIF(current_setting('humaux.tenant_id', true), '')::uuid
    AND EXISTS (SELECT FROM control.user_reasoning_profiles AS profile
      WHERE (profile.tenant_id, profile.profile_id, profile.profile_version) =
        (reasoning_capability_probes.tenant_id, reasoning_capability_probes.profile_id,
         reasoning_capability_probes.profile_version)
        AND profile.enabled AND profile.user_id = NULLIF(current_setting('humaux.user_id', true), '')::uuid)
  )
  WITH CHECK (
    tenant_id = NULLIF(current_setting('humaux.tenant_id', true), '')::uuid
    AND EXISTS (SELECT FROM control.user_reasoning_profiles AS profile
      WHERE (profile.tenant_id, profile.profile_id, profile.profile_version) =
        (reasoning_capability_probes.tenant_id, reasoning_capability_probes.profile_id,
         reasoning_capability_probes.profile_version)
        AND profile.enabled AND profile.user_id = NULLIF(current_setting('humaux.user_id', true), '')::uuid)
  );

ALTER TABLE control.egress_policies
  ADD COLUMN raw_image_allowed boolean NOT NULL DEFAULT false,
  ADD COLUMN raw_audio_allowed boolean NOT NULL DEFAULT false,
  ADD COLUMN raw_document_allowed boolean NOT NULL DEFAULT false,
  ADD COLUMN consent_text_version text,
  ADD COLUMN granted_by uuid,
  ADD COLUMN granted_at timestamptz,
  ADD CONSTRAINT raw_egress_consent_receipt CHECK (
    NOT (raw_image_allowed OR raw_audio_allowed OR raw_document_allowed)
    OR (consent_text_version IS NOT NULL AND btrim(consent_text_version) <> ''
        AND granted_by IS NOT NULL AND granted_at IS NOT NULL AND isfinite(granted_at))
  ),
  ADD CONSTRAINT raw_egress_consent_member
    FOREIGN KEY (tenant_id, granted_by) REFERENCES control.memberships (tenant_id, user_id);

-- The erasure closure still checks and removes these legacy rows by their original identity.
-- NOT VALID preserves those rows and prevents new parts or updates from reactivating the table.
ALTER TABLE private.artifact_parts ADD CONSTRAINT artifact_parts_retired CHECK (false) NOT VALID;
COMMENT ON TABLE private.artifact_parts IS
  'Legacy erasure-compatible storage. Preserve existing rows until ordinary erasure or a separately approved retirement.';
