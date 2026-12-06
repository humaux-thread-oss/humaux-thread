-- §8.4 / §8.8: retain the exact candidate bytes and the immutable Evidence revision.
-- ADR-0121 D-A excludes transient candidates from knowledge backups. Keep their IDs as historical provenance.
ALTER TABLE private.observations
    ADD COLUMN raw_payload bytea,
    ADD COLUMN payload_sha256 bytea GENERATED ALWAYS AS (sha256(raw_payload)) STORED,
    ADD COLUMN source_revision bytea,
    ADD COLUMN memory_id uuid UNIQUE,
    ADD COLUMN rejected_candidate_id uuid UNIQUE,
    ADD CONSTRAINT observations_memory_fkey FOREIGN KEY (tenant_id, memory_id)
        REFERENCES private.memory_records(tenant_id, memory_id) ON DELETE CASCADE,
    ADD CONSTRAINT observations_payload_basis CHECK (
        (raw_payload IS NULL AND source_revision IS NULL AND num_nonnulls(memory_id, rejected_candidate_id) = 0)
        OR (raw_payload IS NOT NULL AND source_revision IS NOT NULL AND octet_length(source_revision) = 32
            AND num_nonnulls(memory_id, rejected_candidate_id) = 1)
    );

-- §37: hide the raw copy at logical erasure of its Memory or source. Purge removes it physically.
CREATE POLICY observations_payload_visibility ON private.observations AS RESTRICTIVE
FOR SELECT USING (
    raw_payload IS NULL OR current_user = 'role_migration_owner' OR (
        (memory_id IS NULL OR EXISTS (
            SELECT FROM private.memory_records AS memory
            WHERE memory.tenant_id = observations.tenant_id AND memory.memory_id = observations.memory_id
              AND memory.status <> 'revoked'
        )) AND NOT EXISTS (
            SELECT FROM ops.outbox AS outbox JOIN projection.stream_log AS stream USING (tenant_id, commit_seq)
            WHERE outbox.tenant_id = observations.tenant_id AND outbox.evidence_id = observations.evidence_id
              AND stream.state = 'TOMBSTONED'
        )
    )
);

CREATE POLICY observations_payload_immutable ON private.observations AS RESTRICTIVE
FOR UPDATE USING (raw_payload IS NULL) WITH CHECK (raw_payload IS NULL);
