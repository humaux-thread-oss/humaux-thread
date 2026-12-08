DO $$
DECLARE
  tenant constant uuid := 'ae000000-0000-0000-0000-000000000001';
  owner_id constant uuid := 'ae000000-0000-0000-0000-000000000002';
  artifact constant uuid := 'ae000000-0000-0000-0000-000000000003';
  part constant uuid := 'ae000000-0000-0000-0000-000000000004';
BEGIN
  IF NOT EXISTS (
      SELECT FROM private.artifact_parts p JOIN private.artifacts a USING (artifact_id)
      WHERE (p.tenant_id, p.artifact_id, p.artifact_part_id, p.ordinal, p.created_at) =
        (tenant, artifact, part, 7, '2026-10-01T12:00:00Z'::timestamptz)
        AND a.artifact_kind = 'PDF' AND a.object_locator = 'fixture://legacy-locator'
  ) THEN
    RAISE EXCEPTION '0349 changed the legacy artifact part or locator';
  END IF;
  IF NOT EXISTS (SELECT FROM control.egress_policies WHERE tenant_id = tenant
                 AND private_retrieval_external_allowed
                 AND NOT (raw_image_allowed OR raw_audio_allowed OR raw_document_allowed)
                 AND consent_text_version IS NULL AND granted_by IS NULL AND granted_at IS NULL) THEN
    RAISE EXCEPTION '0349 changed existing egress or implicitly granted raw consent';
  END IF;
  BEGIN
    UPDATE private.artifact_parts SET ordinal = 8 WHERE artifact_part_id = part;
    RAISE EXCEPTION 'retired part remained writable';
  EXCEPTION WHEN check_violation THEN NULL;
  END;
  BEGIN
    INSERT INTO private.artifact_parts (tenant_id, artifact_id) VALUES (tenant, artifact);
    RAISE EXCEPTION 'retired table accepted a new part';
  EXCEPTION WHEN check_violation THEN NULL;
  END;
  BEGIN
    UPDATE control.egress_policies SET raw_image_allowed = true WHERE tenant_id = tenant;
    RAISE EXCEPTION 'raw image consent accepted without a receipt';
  EXCEPTION WHEN check_violation THEN NULL;
  END;
  UPDATE control.egress_policies
    SET raw_image_allowed = true, consent_text_version = 'fixture-v1', granted_by = owner_id, granted_at = now()
    WHERE tenant_id = tenant;
  PERFORM set_config('humaux.tenant_id', tenant::text, true);
  SET LOCAL ROLE role_migration_owner;
  -- Same delete predicate used by evidence closure purge and erasure replay.
  DELETE FROM private.artifact_parts WHERE tenant_id = tenant AND artifact_id = ANY(ARRAY[artifact]);
  IF NOT FOUND THEN
    RAISE EXCEPTION 'erasure role could not delete the legacy part';
  END IF;
  RESET ROLE;
END
$$;
