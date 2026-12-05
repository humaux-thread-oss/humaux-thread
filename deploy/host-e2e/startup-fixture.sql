\if :{?finish_sparse}
BEGIN;
SELECT tenant_id FROM control.workspaces WHERE workspace_id = :'workspace' \gset
SELECT set_config('humaux.tenant_id', :'tenant_id', true) AS rig_tenant,
       set_config('humaux.workspace_id', :'workspace', true) AS rig_workspace \gset

SELECT r.run_id, r.boundary_seq, r.projection_version, jsonb_build_object(
    'run_id', r.run_id, 'generation', r.generation, 'boundary_seq', r.boundary_seq,
    'h2', k.issued_highwater, 'bm25_missing_points', 0,
    'sparse_coverage', jsonb_build_object('activation', k.sparse_activation, 'placement', p.sparse_route_id,
                                        'embedding_version', 'host-fixture-v1', 'strays', 0)) AS sparse_report
FROM projection.rebuild_runs r
JOIN projection.stream_checkpoints k USING (tenant_id, scope_kind, scope_id, domain, projection_kind, projection_version)
JOIN projection.tenant_placements p ON p.tenant_id = k.tenant_id AND p.projection_family = 'private_memory_v1'
WHERE r.tenant_id = :'tenant_id' AND r.scope_kind = 'workspace' AND r.scope_id = :'workspace'
  AND r.domain = 'private_memory' AND r.projection_kind = 'PRIVATE_MEMORY' AND r.closed_at IS NULL
  AND k.serving AND k.issued_highwater = r.boundary_seq
  AND p.collection_name = 'startup_fixture' AND p.shard_key IS NULL
  AND (SELECT count(*) FROM projection.private_memory_points v
       WHERE (v.tenant_id, v.scope_kind, v.scope_id, v.domain, v.projection_kind, v.projection_version)
           = (k.tenant_id, k.scope_kind, k.scope_id, k.domain, k.projection_kind, k.projection_version)
         AND v.embedding_version = 'host-fixture-v1') = :'sparse_count'::bigint \gset

SET LOCAL ROLE role_maintenance;
SELECT projection.rebuild_close(:'run_id', :'boundary_seq', 'equivalent', :'sparse_count',
                                NULL, :'sparse_report'::jsonb) AS closed \gset
SET LOCAL ROLE role_gateway;
SELECT encode(projection.sparse_coverage_identity(
    :'tenant_id', 'workspace', :'workspace', 'private_memory', 'PRIVATE_MEMORY', :'projection_version',
    'startup_fixture', NULL, 'host-fixture-v1'), 'hex') AS coverage_sha256 \gset
COMMIT;
SELECT jsonb_build_object('run_id', :'run_id', 'coverage_sha256', :'coverage_sha256',
                          'point_count', :'sparse_count'::bigint);
\quit
\endif

BEGIN;
SELECT tenant_id FROM control.workspaces WHERE workspace_id = :'workspace' \gset
SELECT uuidv7() AS project, uuidv7() AS lookup_target, uuidv7() AS memory, uuidv7() AS evidence,
       uuidv7() AS task, uuidv7() AS point, left(replace(gen_random_uuid()::text, '-', ''), 20) AS marker \gset

INSERT INTO private.continuity_projects
    (tenant_id, workspace_id, project_id, title, lifecycle_state)
VALUES (:'tenant_id', :'workspace', :'project', 'P', 'ACTIVE');

\if :lookup
INSERT INTO private.continuity_projects
    (tenant_id, workspace_id, project_id, title, lifecycle_state)
VALUES (:'tenant_id', :'workspace', :'lookup_target', 'Lookup target', 'ACTIVE');
\endif

INSERT INTO coord.tasks (tenant_id, task_id, title, project_id)
VALUES (:'tenant_id', :'task', 'Synthetic startup',
        CASE WHEN :'lookup'::boolean THEN :'lookup_target'::uuid ELSE :'project'::uuid END);

INSERT INTO private.evidence_objects
    (tenant_id, evidence_id, evidence_kind, payload_sha256, data_class, origin_class,
     visibility_class, visibility_workspace_id, reasoning_domain_id)
VALUES (:'tenant_id', :'evidence', 'EVENT', sha256(convert_to(:'marker', 'UTF8')), 'INTERNAL',
        'DirectUserInput', 'WORKSPACE_SHARED', :'workspace', :'reasoning_domain');

INSERT INTO private.memory_records
    (tenant_id, memory_id, memory_type, content, visibility_class, visibility_workspace_id,
     authority_class, confidence, status, asserted_at)
VALUES (:'tenant_id', :'memory', 'LESSON',
        jsonb_build_object('key_claim', CASE WHEN :'lookup'::boolean THEN left(:'marker', 1) ELSE :'marker' END),
        'WORKSPACE_SHARED', :'workspace', 'PrivateKnowledge', 0.9, 'active', clock_timestamp());

INSERT INTO private.memory_evidence (memory_id, evidence_id, role, grounding_mode)
VALUES (:'memory', :'evidence', 'PRIMARY', 'SNAPSHOT');

INSERT INTO private.memory_projects
    (tenant_id, memory_id, project_id, relation, source_kind, rule_id_ver, decision_evidence_id)
VALUES (:'tenant_id', :'memory', :'project', 'ATTRIBUTED_TO', 'DECLARED', 'declared@1', :'evidence');

\if :lookup
SELECT uuidv7() AS source_business, uuidv7() AS target_business,
       uuidv7() AS procedure_memory, uuidv7() AS procedure_point \gset
INSERT INTO private.subjects (tenant_id, subject_id, kind, display_name)
VALUES (:'tenant_id', :'source_business', 'BUSINESS', 'Fixture source'),
       (:'tenant_id', :'target_business', 'BUSINESS', 'Fixture target');

INSERT INTO private.project_facets (tenant_id, project_id, kind, value)
VALUES (:'tenant_id', :'project', 'CHANNEL', 'marketplace'),
       (:'tenant_id', :'lookup_target', 'CHANNEL', 'marketplace');

INSERT INTO private.project_subject_relations
    (tenant_id, relation_id, revision, src_id, dst_id, relation_kind, valid, decided_by,
     factual_evidence_ids, authorization_evidence_id)
VALUES (:'tenant_id', uuidv7(), 1, :'project', :'source_business', 'SERVES', '{[2000-01-01,)}',
        'rule:test_fixture@1', '{}', :'evidence'),
       (:'tenant_id', uuidv7(), 1, :'lookup_target', :'target_business', 'SERVES', '{[2000-01-01,)}',
        'rule:test_fixture@1', '{}', :'evidence');

INSERT INTO private.memory_records
    (tenant_id, memory_id, memory_type, content, visibility_class, visibility_workspace_id,
     authority_class, confidence, status, asserted_at)
VALUES (:'tenant_id', :'procedure_memory', 'PROCEDURE',
        jsonb_build_object('key_claim', :'marker' || ' synthetic procedure'),
        'WORKSPACE_SHARED', :'workspace', 'PrivateKnowledge', 0.9, 'active', clock_timestamp());

INSERT INTO private.memory_evidence (memory_id, evidence_id, role, grounding_mode)
VALUES (:'procedure_memory', :'evidence', 'PRIMARY', 'SNAPSHOT');

INSERT INTO private.memory_projects
    (tenant_id, memory_id, project_id, relation, source_kind, rule_id_ver, decision_evidence_id)
VALUES (:'tenant_id', :'procedure_memory', :'project', 'ATTRIBUTED_TO', 'DECLARED', 'declared@1', :'evidence');

INSERT INTO private.memory_applicability
    (tenant_id, memory_id, scope, channel_key, qualifiers, status, assignment_method,
     decision_evidence_id)
VALUES (:'tenant_id', :'procedure_memory', 'CHANNEL_GENERIC', 'marketplace',
        '{"implementation_languages":[],"exclusions":[]}', 'APPROVED', 'OWNER_CONSOLE', :'evidence');
\endif

UPDATE projection.tenant_placements SET collection_name = 'startup_fixture',
    point_count = CASE WHEN :'lookup'::boolean THEN 2 ELSE 1 END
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

\if :lookup
INSERT INTO projection.private_memory_points
    (point_id, tenant_id, scope_kind, scope_id, domain, projection_kind, projection_version,
     embedding_version, memory_id, source_updated_at, body_sha256)
SELECT :'procedure_point', tenant_id, 'workspace', :'workspace', :'domain', :'projection_kind',
       :'projection_version', 'host-fixture-v1', memory_id, updated_at, sha256(convert_to(content::text, 'UTF8'))
FROM private.memory_records WHERE tenant_id = :'tenant_id' AND memory_id = :'procedure_memory';

INSERT INTO projection.embedding_fingerprints
    (fingerprint_sha256, embedding_version, provider, model_id, model_revision, dimension,
     task_type, preprocessing_version, projection_contract_version, dtype, normalization, distance)
VALUES (sha256(convert_to('host-fixture-v1', 'UTF8')), 'host-fixture-v1', 'host-fixture', 'fixed-vector',
        '1', 4, 'fixture', '1', '1', 'float32', 'none', 'Cosine');

SET LOCAL ROLE role_maintenance;
SELECT set_config('humaux.tenant_id', :'tenant_id', true) AS rig_tenant \gset
SELECT run_id FROM projection.rebuild_open(:'tenant_id', 'workspace', :'workspace', :'domain', :'projection_kind',
    :'projection_version', sha256(convert_to('host-fixture-v1', 'UTF8'))) \gset
\endif

COMMIT;
\if :lookup
SELECT json_build_object('tenant', :'tenant_id', 'workspace', :'workspace', 'task', :'task',
                         'point', :'point', 'memory', :'memory', 'marker', :'marker',
                         'procedure_point', :'procedure_point', 'procedure_memory', :'procedure_memory',
                         'rebuild_run', :'run_id');
\else
SELECT json_build_object('tenant', :'tenant_id', 'workspace', :'workspace', 'task', :'task',
                         'point', :'point', 'memory', :'memory', 'marker', :'marker');
\endif
