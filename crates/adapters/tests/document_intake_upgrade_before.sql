INSERT INTO control.tenants (tenant_id, name) VALUES ('ae000000-0000-0000-0000-000000000001', 'upgrade tenant');
INSERT INTO control.users (user_id) VALUES ('ae000000-0000-0000-0000-000000000002');
INSERT INTO control.memberships (tenant_id, user_id, role, state)
VALUES ('ae000000-0000-0000-0000-000000000001','ae000000-0000-0000-0000-000000000002','OWNER','ACTIVE');
INSERT INTO control.egress_policies (tenant_id, private_retrieval_external_allowed)
VALUES ('ae000000-0000-0000-0000-000000000001',true);
WITH domain AS (
  INSERT INTO control.private_reasoning_domains (tenant_id,name)
  VALUES ('ae000000-0000-0000-0000-000000000001','upgrade fixture')
  RETURNING tenant_id, reasoning_domain_id
)
INSERT INTO private.evidence_objects
  (tenant_id, evidence_id, evidence_kind, payload_sha256, data_class, origin_class,
   visibility_class, visibility_user_id, reasoning_domain_id)
SELECT tenant_id, 'ae000000-0000-0000-0000-000000000003','ARTIFACT', sha256('legacy synthetic'::bytea),
       'PRIVATE','UploadedArtifact','USER_PRIVATE','ae000000-0000-0000-0000-000000000002', reasoning_domain_id
FROM domain;
INSERT INTO private.artifacts (artifact_id, artifact_kind, object_locator)
VALUES ('ae000000-0000-0000-0000-000000000003','PDF','fixture://legacy-locator');
INSERT INTO private.artifact_parts (tenant_id, artifact_id, artifact_part_id, ordinal, created_at)
VALUES ('ae000000-0000-0000-0000-000000000001','ae000000-0000-0000-0000-000000000003',
        'ae000000-0000-0000-0000-000000000004',7,'2026-10-01T12:00:00Z');
