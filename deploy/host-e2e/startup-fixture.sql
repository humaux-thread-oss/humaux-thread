BEGIN;
SELECT tenant_id FROM control.workspaces WHERE workspace_id = :'workspace' \gset
SELECT uuidv7() AS project, uuidv7() AS memory, uuidv7() AS evidence,
       uuidv7() AS task, uuidv7() AS point, left(replace(gen_random_uuid()::text, '-', ''), 20) AS marker \gset

INSERT INTO private.continuity_projects
    (tenant_id, workspace_id, project_id, title, lifecycle_state)
VALUES (:'tenant_id', :'workspace', :'project', 'P', 'ACTIVE');

INSERT INTO coord.tasks (tenant_id, task_id, title, project_id)
VALUES (:'tenant_id', :'task', 'Synthetic startup', :'project');

INSERT INTO private.evidence_objects
    (tenant_id, evidence_id, evidence_kind, payload_sha256, data_class, origin_class,
     visibility_class, visibility_workspace_id, reasoning_domain_id)
VALUES (:'tenant_id', :'evidence', 'EVENT', sha256(convert_to(:'marker', 'UTF8')), 'INTERNAL',
        'DirectUserInput', 'WORKSPACE_SHARED', :'workspace', :'reasoning_domain');

INSERT INTO private.memory_records
    (tenant_id, memory_id, memory_type, content, visibility_class, visibility_workspace_id,
     authority_class, confidence, status, asserted_at)
VALUES (:'tenant_id', :'memory', 'LESSON', jsonb_build_object('key_claim', :'marker'),
        'WORKSPACE_SHARED', :'workspace', 'PrivateKnowledge', 0.9, 'active', clock_timestamp());

INSERT INTO private.memory_evidence (memory_id, evidence_id, role, grounding_mode)
VALUES (:'memory', :'evidence', 'PRIMARY', 'SNAPSHOT');

INSERT INTO private.memory_projects
    (tenant_id, memory_id, project_id, relation, source_kind, rule_id_ver, decision_evidence_id)
VALUES (:'tenant_id', :'memory', :'project', 'ATTRIBUTED_TO', 'DECLARED', 'declared@1', :'evidence');

UPDATE projection.tenant_placements SET collection_name = 'startup_fixture', point_count = 1
WHERE tenant_id = :'tenant_id' AND projection_family = 'private_memory_v1';

SELECT domain, projection_kind, projection_version FROM projection.stream_checkpoints
WHERE tenant_id = :'tenant_id' AND scope_kind = 'workspace' AND scope_id = :'workspace'
  AND domain = 'private_memory' AND projection_kind = 'PRIVATE_MEMORY' AND serving \gset

INSERT INTO projection.private_memory_points
    (point_id, tenant_id, scope_kind, scope_id, domain, projection_kind, projection_version,
     embedding_version, memory_id, source_updated_at, body_sha256)
SELECT :'point', tenant_id, 'workspace', :'workspace', :'domain', :'projection_kind', :'projection_version',
       'host-fixture-v1', memory_id, updated_at, sha256(convert_to(content::text, 'UTF8'))
FROM private.memory_records WHERE tenant_id = :'tenant_id' AND memory_id = :'memory';

COMMIT;
SELECT json_build_object('tenant', :'tenant_id', 'workspace', :'workspace', 'task', :'task',
                         'point', :'point', 'memory', :'memory', 'marker', :'marker');
