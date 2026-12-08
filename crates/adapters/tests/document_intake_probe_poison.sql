DO $$
DECLARE
  tenant uuid := uuidv7();
  foreign_tenant uuid := uuidv7();
  owner_id uuid := uuidv7();
  outsider uuid := uuidv7();
  credential uuid := uuidv7();
  profile uuid := uuidv7();
  root uuid := uuidv7();
  constraint_hit text;
  digest bytea := sha256('synthetic salted unit'::bytea);
BEGIN
  INSERT INTO control.tenants (tenant_id, name) VALUES (tenant, 'probe fixture'),(foreign_tenant, 'foreign tenant');
  INSERT INTO control.users (user_id) VALUES (owner_id), (outsider);
  INSERT INTO control.memberships (tenant_id, user_id, role, state)
    VALUES (tenant, owner_id, 'OWNER','ACTIVE'),(tenant, outsider,'MEMBER','ACTIVE');
  INSERT INTO control.credentials (tenant_id, credential_id, purpose, openbao_ref)
    VALUES (tenant, credential, 'USER_REASONING', 'fixture-only');
  INSERT INTO control.user_reasoning_profiles
    (tenant_id, user_id, profile_id, provider_id, model_id, credential_ref, capabilities)
    VALUES (tenant, owner_id, profile, 'synthetic', 'fixture', credential, ARRAY['TEXT','AUDIO_IN','PDF_IN']);
  BEGIN
    UPDATE control.user_reasoning_profiles SET capabilities = ARRAY['VIDEO_IN'], profile_version = 2 WHERE profile_id = profile;
    RAISE EXCEPTION 'unknown profile capability accepted';
  EXCEPTION WHEN check_violation THEN NULL;
  END;
  BEGIN
    UPDATE control.user_reasoning_profiles SET capabilities = '{}', profile_version = 2 WHERE profile_id = profile;
    RAISE EXCEPTION 'empty profile capabilities accepted';
  EXCEPTION WHEN check_violation THEN NULL;
  END;
  BEGIN
    UPDATE control.user_reasoning_profiles SET model_id = 'changed' WHERE profile_id = profile;
    RAISE EXCEPTION 'profile changed without invalidating older probe version';
  EXCEPTION WHEN check_violation THEN
    GET STACKED DIAGNOSTICS constraint_hit = CONSTRAINT_NAME;
    IF constraint_hit <> 'document_probe_profile_version' THEN RAISE; END IF;
  END;
  INSERT INTO control.reasoning_capability_probes
    (tenant_id, profile_id, profile_version, adapter_version, modality, level, result, limits)
    VALUES (tenant, profile, 1, 'adapter1', 'PDF','PROBED','OK','{"pages":2}'),
           (tenant, profile, 2, 'adapter1', 'PDF','PROBED','UNKNOWN','{}');
  BEGIN
    INSERT INTO control.reasoning_capability_probes
      (tenant_id, profile_id, profile_version, adapter_version, modality, level, result)
      VALUES (foreign_tenant, profile,1,'adapter1','PDF','PROBED','OK');
    RAISE EXCEPTION 'probe bound to a foreign profile';
  EXCEPTION WHEN foreign_key_violation THEN NULL;
  END;
  BEGIN
    UPDATE control.reasoning_capability_probes SET modality = 'VIDEO' WHERE profile_id = profile;
    RAISE EXCEPTION 'unknown probe modality accepted';
  EXCEPTION WHEN check_violation THEN NULL;
  END;

  INSERT INTO private.upload_sessions
    (tenant_id, session_id, owner_user_id, received_at, deadline_at, nonce, visibility_class)
    VALUES (tenant, root, owner_id, statement_timestamp(), statement_timestamp() + interval '24 hours', uuidv7(), 'USER_PRIVATE');
  PERFORM set_config('humaux.tenant_id', tenant::text, true);
  PERFORM set_config('humaux.user_id', owner_id::text, true);
  SET LOCAL ROLE role_private_worker;
  INSERT INTO private.artifact_poison (tenant_id, artifact_id, sha256, parser_version, limit_hit)
    VALUES (tenant, root, digest, 'parser1', 'CPU');
  BEGIN
    INSERT INTO private.artifact_poison (tenant_id, artifact_id, sha256, parser_version, limit_hit)
      VALUES (tenant, root, digest, 'parser1', 'CPU');
    RAISE EXCEPTION 'second poison row for identical parser and input accepted';
  EXCEPTION WHEN unique_violation THEN NULL;
  END;
  INSERT INTO private.artifact_poison (tenant_id, artifact_id, sha256, parser_version, limit_hit)
    VALUES (tenant, root, digest, 'parser2', 'CPU');
  IF (SELECT count(*) FROM control.reasoning_capability_probes WHERE result = 'OK') <> 1
     OR (SELECT count(*) FROM control.reasoning_capability_probes) <> 1
     OR (SELECT count(*) FROM private.artifact_poison) <> 2 THEN
    RAISE EXCEPTION 'worker failed to read current probe and versioned poison records';
  END IF;
  UPDATE private.artifact_poison SET parser_version = 'rewrite';
  IF FOUND THEN
    RAISE EXCEPTION 'worker could rewrite the poison retry boundary';
  END IF;
  RESET ROLE;
  UPDATE control.user_reasoning_profiles SET profile_version = 2, model_id = 'changed' WHERE profile_id = profile;
  SET LOCAL ROLE role_private_worker;
  IF (SELECT count(*) FROM control.reasoning_capability_probes WHERE result = 'UNKNOWN') <> 1
     OR EXISTS (SELECT FROM control.reasoning_capability_probes WHERE result = 'OK') THEN
    RAISE EXCEPTION 'profile update kept a stale successful probe';
  END IF;
  PERFORM set_config('humaux.user_id', outsider::text, true);
  IF EXISTS (SELECT FROM control.reasoning_capability_probes)
     OR EXISTS (SELECT FROM private.artifact_poison) THEN
    RAISE EXCEPTION 'worker read another owner''s probe or poison';
  END IF;
  RESET ROLE;
END
$$;
