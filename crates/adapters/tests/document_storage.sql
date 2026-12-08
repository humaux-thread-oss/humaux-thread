DO $$
DECLARE
  tenant uuid := uuidv7();
  doc uuid := uuidv7();
  person uuid := uuidv7();
BEGIN
  INSERT INTO control.tenants (tenant_id, name) VALUES (tenant, 'm17 merge fixture');
  INSERT INTO private.subjects (tenant_id, subject_id, kind, display_name)
  VALUES (tenant, doc, 'DOCUMENT', 'DOCUMENT'), (tenant, person, 'PERSON', 'fixture');
  BEGIN
    UPDATE private.subjects SET merged_into = doc WHERE subject_id = person;
    RAISE EXCEPTION 'G-DOC-17: DOCUMENT accepted as merge target';
  EXCEPTION WHEN foreign_key_violation THEN
    NULL;
  END;
  BEGIN
    UPDATE private.subjects SET merged_into = person WHERE subject_id = doc;
    RAISE EXCEPTION 'G-DOC-17: DOCUMENT accepted as merge source';
  EXCEPTION WHEN check_violation THEN
    NULL;
  END;
END
$$;

DO $$
DECLARE
  tenants uuid[] := ARRAY[uuidv7(), uuidv7()];
  actors uuid[] := ARRAY[uuidv7(), uuidv7()];
  tenant uuid;
  actor uuid;
  other_actor uuid;
  doc uuid;
  other_doc uuid;
  workspace uuid;
  project uuid;
  domain_id uuid;
  receipt uuid;
  ver uuid;
  first_ver uuid;
  first_receipt uuid;
  second_receipt uuid;
  observation uuid;
  alternate_observation uuid;
  extraction uuid;
  memory uuid;
  i integer;
  side integer;
  relation text;
  row_count bigint;
  body text;
  relations text[] := ARRAY['document_versions', 'document_receipts', 'document_extractions',
      'document_nodes', 'document_state', 'document_adoptions', 'memory_source_spans'];
BEGIN
  INSERT INTO control.tenants (tenant_id, name)
    SELECT id, 'm17 storage fixture' FROM unnest(tenants) id;
  INSERT INTO control.users (user_id) SELECT unnest(actors);
  FOR side IN 1..2 LOOP
    tenant := tenants[side];
    actor := actors[side];
    other_actor := actors[3 - side];
    doc := uuidv7();
    other_doc := uuidv7();
    workspace := uuidv7();
    project := uuidv7();
    INSERT INTO control.workspaces (tenant_id, workspace_id, name) VALUES (tenant, workspace, 'fixture');
    INSERT INTO control.memberships (tenant_id, user_id, role, state)
      VALUES (tenant, actor, 'OWNER', 'ACTIVE'), (tenant, other_actor, 'MEMBER', 'ACTIVE');
    INSERT INTO control.workspace_memberships (tenant_id, workspace_id, user_id, role)
      VALUES (tenant, workspace, actor, 'OWNER');
    INSERT INTO private.continuity_projects (tenant_id, workspace_id, project_id, title)
      VALUES (tenant, workspace, project, 'fixture');
    INSERT INTO control.private_reasoning_domains (tenant_id, name)
      VALUES (tenant, 'fixture') RETURNING reasoning_domain_id INTO domain_id;
    INSERT INTO private.subjects (tenant_id, subject_id, kind, display_name)
      VALUES (tenant, doc, 'DOCUMENT', 'DOCUMENT'), (tenant, other_doc, 'DOCUMENT', 'DOCUMENT');

    FOR i IN 1..4 LOOP
      body := CASE WHEN i = 2 THEN 'B' ELSE repeat('界', 500) END;
      INSERT INTO private.evidence_objects
        (tenant_id, evidence_kind, payload_sha256, data_class, origin_class,
         visibility_class, visibility_user_id, reasoning_domain_id)
      VALUES (tenant, 'ARTIFACT', sha256(convert_to(body, 'UTF8')), 'PRIVATE', 'UploadedArtifact',
        'USER_PRIVATE', actor, domain_id) RETURNING evidence_id INTO receipt;
      INSERT INTO private.artifacts (artifact_id, artifact_kind) VALUES (receipt, 'TEXT');
      INSERT INTO private.document_versions (tenant_id, document_id, receipt_evidence_id, title)
      VALUES (tenant, CASE WHEN i = 4 THEN other_doc ELSE doc END, receipt, 'same title')
      RETURNING version_id INTO ver;
      IF i = 1 THEN
        first_ver := ver;
        first_receipt := receipt;
        BEGIN
          INSERT INTO private.document_receipts (tenant_id, evidence_id, ingest_channel, received_payload_kind,
            original_bytes_verified, original_retained, coverage, attribution_mode)
          VALUES (tenant, receipt, 'UPLOAD_API', 'ORIGINAL_BYTES', true, true, 'FULL', 'WHOLE');
          RAISE EXCEPTION 'receipt retained an original';
        EXCEPTION WHEN check_violation THEN NULL;
        END;
      ELSIF i = 2 THEN
        second_receipt := receipt;
      END IF;
      INSERT INTO private.document_receipts
        (tenant_id, evidence_id, ingest_channel, received_payload_kind, original_bytes_verified, coverage, attribution_mode)
      VALUES (tenant, receipt, 'MCP_TEXT', 'FULL_TEXT', false, 'FULL', 'WHOLE');
      WITH run AS (
        INSERT INTO private.processing_runs
          (tenant_id,evidence_id,processor_kind,processor_version,model_provider,model_id,model_revision,prompt_version,
           prompt_hash,parser_version,evidence_payload_sha256,source_hash,context_snapshot_seq)
        VALUES (tenant,receipt,'parse','1','synthetic','fixture','1','1','fixture','1',
          ARRAY[sha256(convert_to(body,'UTF8'))], sha256(convert_to(body,'UTF8')), 0)
        RETURNING processing_run_id
      )
      INSERT INTO private.observations (tenant_id,evidence_id,processing_run_id,processor,model,content)
        SELECT tenant,receipt,processing_run_id,'parse','fixture','{}' FROM run
        RETURNING observation_id INTO observation;
      INSERT INTO private.document_extractions
        (tenant_id, receipt_evidence_id, observation_id, processor, processor_version, config_sha256)
      VALUES (tenant, receipt, observation, 'parse', '1', sha256(''::bytea)) RETURNING extraction_id INTO extraction;
      INSERT INTO private.document_nodes (tenant_id, extraction_id, ordinal, body, derivation, start_cp, end_cp)
        VALUES (tenant, extraction, 0, body, 'LOCAL_TEXT', 0, char_length(body));
    END LOOP;

    INSERT INTO private.observations (tenant_id,evidence_id,processing_run_id,processor,model,content)
      SELECT tenant,receipt,processing_run_id,'parse','fixture','{}'
      FROM private.observations WHERE observation_id = observation
      RETURNING observation_id INTO alternate_observation;
    INSERT INTO private.document_extractions (tenant_id, receipt_evidence_id, observation_id,
      processor, processor_version, config_sha256, published)
    VALUES (tenant, receipt, alternate_observation, 'parse', '2', sha256(''::bytea), false);
    ASSERT (SELECT count(*) = 2 AND count(*) FILTER (WHERE published) = 1
      FROM private.document_extractions WHERE tenant_id = tenant AND receipt_evidence_id = receipt),
      'alternate recipe displaced canonical publication';
    BEGIN
      INSERT INTO private.observations (tenant_id,evidence_id,processing_run_id,processor,model,content)
        SELECT tenant,receipt,processing_run_id,'parse','fixture','{}'
        FROM private.observations WHERE observation_id = observation
        RETURNING observation_id INTO alternate_observation;
      INSERT INTO private.document_extractions (tenant_id, receipt_evidence_id, observation_id,
        processor, processor_version, config_sha256)
      VALUES (tenant, receipt, alternate_observation, 'parse', '3', sha256(''::bytea));
      RAISE EXCEPTION 'second canonical publication accepted';
    EXCEPTION WHEN unique_violation THEN NULL;
    END;

    ASSERT (SELECT count(DISTINCT version_id) = 4 AND count(DISTINCT document_id) = 2
       AND count(DISTINCT evidence.payload_sha256) = 2 AND count(DISTINCT receipt_evidence_id) = 4
       FROM private.document_versions version JOIN private.evidence_objects evidence
       ON (version.tenant_id, version.receipt_evidence_id) = (evidence.tenant_id, evidence.evidence_id)
       WHERE version.tenant_id = tenant), 'G-DOC-1: A/B/A plus byte-identical separate document';
    ASSERT (SELECT count(*) = 3 FROM private.document_versions WHERE tenant_id = tenant AND document_id = doc),
       'G-DOC-1: A/B/A collapsed';
    ASSERT (SELECT bool_and(NOT original_retained) FROM private.document_receipts WHERE tenant_id = tenant);
    BEGIN
      INSERT INTO private.document_nodes (tenant_id, extraction_id, ordinal, body)
      VALUES (tenant, extraction, 1, repeat('界', 500) || 'x');
      RAISE EXCEPTION 'C-12: accepted a 1501-byte block';
    EXCEPTION WHEN check_violation THEN NULL;
    END;
    BEGIN
      INSERT INTO private.document_state (tenant_id, document_id, scope_kind, authority_state)
        VALUES (tenant, doc, 'GLOBAL', 'RESOLVED');
      RAISE EXCEPTION 'G-DOC-8: resolved empty head accepted';
    EXCEPTION WHEN check_violation THEN NULL;
    END;
    BEGIN
      INSERT INTO private.document_state (tenant_id, document_id, scope_kind, authority_state, head_version_id)
        VALUES (tenant, doc, 'GLOBAL', 'RESOLVED', ver);
      RAISE EXCEPTION 'G-DOC-8: different-document head accepted';
    EXCEPTION WHEN foreign_key_violation THEN NULL;
    END;
    INSERT INTO private.document_state
      (tenant_id, document_id, scope_kind, authority_state, head_version_id, head_generation)
      VALUES (tenant, doc, 'GLOBAL', 'RESOLVED', first_ver, 2);
    INSERT INTO private.document_state (tenant_id, document_id, scope_kind, scope_project_id, authority_state)
      VALUES (tenant, doc, 'PROJECT', project, 'UNKNOWN');
    INSERT INTO private.document_adoptions
      (tenant_id, document_id, scope_kind, version_id, basis_evidence_id, decided_by, expected_generation)
      VALUES (tenant, doc, 'GLOBAL', first_ver, receipt, 'principal:' || actor, 1);

    INSERT INTO private.memory_records
      (tenant_id, memory_type, content, visibility_class, visibility_user_id, authority_class, confidence, status, asserted_at)
      VALUES (tenant, 'NOTE', '{}', 'USER_PRIVATE', actor, 'PrivateKnowledge', 0.9, 'active', now())
      RETURNING memory_id INTO memory;
    BEGIN
      INSERT INTO private.memory_source_spans (tenant_id, memory_id, evidence_id, extraction_id,
           ordinal, start_cp, end_cp, exact_sha256)
        VALUES (tenant, memory, receipt, extraction, 0, 0, 1, sha256(convert_to('界','UTF8')));
      SET CONSTRAINTS private.memory_source_spans_provenance IMMEDIATE;
      RAISE EXCEPTION 'span accepted without memory_evidence';
    EXCEPTION WHEN foreign_key_violation THEN NULL;
    END;
    INSERT INTO private.memory_source_spans (tenant_id, memory_id, evidence_id, extraction_id,
         ordinal, start_cp, end_cp, exact_sha256)
      VALUES (tenant, memory, receipt, extraction, 0, 0, 1, sha256(convert_to('界','UTF8')));
    INSERT INTO private.memory_evidence (memory_id, evidence_id, role, grounding_mode, recorded_version)
      VALUES (memory, receipt, 'PRIMARY', 'SNAPSHOT', ver::text);
    SET CONSTRAINTS ALL IMMEDIATE;
    SET CONSTRAINTS ALL DEFERRED;

    PERFORM set_config('humaux.tenant_id', tenant::text, true), set_config('humaux.user_id', actor::text, true);
    SET LOCAL ROLE role_gateway;
    FOREACH relation IN ARRAY relations LOOP
      EXECUTE format('SELECT count(*) FROM private.%I WHERE tenant_id = $1', relation) INTO row_count USING tenant;
      ASSERT row_count > 0, format('tenant %s positive read of %s', side, relation);
    END LOOP;
    BEGIN
      UPDATE private.document_state SET head_generation = 99;
      RAISE EXCEPTION 'gateway updated adoption state directly';
    EXCEPTION WHEN insufficient_privilege THEN NULL;
    END;
    PERFORM set_config('humaux.user_id', other_actor::text, true);
    FOREACH relation IN ARRAY relations LOOP
      EXECUTE format('SELECT count(*) FROM private.%I WHERE tenant_id = $1', relation) INTO row_count USING tenant;
      ASSERT row_count = 0, format('same-tenant wrong actor read %s', relation);
    END LOOP;
    PERFORM set_config('humaux.tenant_id', tenants[3 - side]::text, true),
      set_config('humaux.user_id', other_actor::text, true);
    FOREACH relation IN ARRAY relations LOOP
      EXECUTE format('SELECT count(*) FROM private.%I WHERE tenant_id = $1', relation) INTO row_count USING tenant;
      ASSERT row_count = 0, format('cross-tenant read of %s', relation);
    END LOOP;
    RESET ROLE;
    UPDATE private.evidence_objects SET visibility_class = 'TENANT_SHARED', visibility_user_id = NULL
    WHERE evidence_id = first_receipt;
    ASSERT (SELECT visibility_class = 'TENANT_SHARED' AND visibility_user_id IS NULL
      FROM private.document_versions WHERE version_id = first_ver), 'version did not inherit changed Evidence visibility';
    PERFORM set_config('humaux.tenant_id', tenant::text, true), set_config('humaux.user_id', other_actor::text, true);
    SET LOCAL ROLE role_gateway;
    ASSERT (SELECT count(*) = 1 AND bool_and(scope_kind = 'GLOBAL')
      FROM private.document_state WHERE document_id = doc), 'project pin leaked with visible version but hidden project';
    ASSERT (SELECT count(*) = 0 FROM private.document_adoptions WHERE document_id = doc),
      'adoption leaked with visible version but hidden basis';
    RESET ROLE;
    UPDATE private.evidence_objects SET visibility_class = 'USER_PRIVATE', visibility_user_id = actor
    WHERE evidence_id = first_receipt;
    UPDATE private.evidence_objects SET visibility_class = 'TENANT_SHARED', visibility_user_id = NULL
    WHERE evidence_id = second_receipt;
    DELETE FROM private.document_versions WHERE version_id = first_ver;
    ASSERT (SELECT head_version_id IS NULL AND authority_state = 'UNKNOWN' AND head_generation = 3
      FROM private.document_state WHERE tenant_id = tenant AND document_id = doc AND scope_kind = 'GLOBAL'),
      'erasure did not clear head and preserve generation fencing';
    SET LOCAL ROLE role_gateway;
    ASSERT (SELECT count(*) = 1 FROM private.document_versions WHERE document_id = doc),
      'erasure-disclosure fixture lacks a visible surviving version';
    ASSERT (SELECT count(*) = 0 FROM private.document_state WHERE document_id = doc),
      'erasing a hidden head disclosed its generation';
    RESET ROLE;
  END LOOP;
END
$$;
