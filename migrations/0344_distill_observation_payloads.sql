-- §8.4 / §8.8: retain the exact candidate bytes and the immutable Evidence revision.
ALTER TABLE private.observations
    ADD COLUMN raw_payload bytea,
    ADD COLUMN payload_sha256 bytea GENERATED ALWAYS AS (sha256(raw_payload)) STORED,
    ADD COLUMN source_revision bytea,
    ADD COLUMN memory_id uuid UNIQUE,
    ADD COLUMN rejected_candidate_id uuid UNIQUE REFERENCES private.distill_candidates(candidate_id) ON DELETE CASCADE,
    ADD CONSTRAINT observations_memory_fkey FOREIGN KEY (tenant_id, memory_id)
        REFERENCES private.memory_records(tenant_id, memory_id) ON DELETE CASCADE,
    ADD CONSTRAINT observations_payload_basis CHECK (
        (raw_payload IS NULL AND source_revision IS NULL AND num_nonnulls(memory_id, rejected_candidate_id) = 0)
        OR (raw_payload IS NOT NULL AND source_revision IS NOT NULL AND octet_length(source_revision) = 32
            AND num_nonnulls(memory_id, rejected_candidate_id) = 1)
    );

-- §37: hide the raw copy as soon as its Memory is logically erased. The FK removes it on purge.
CREATE POLICY observations_memory_visibility ON private.observations AS RESTRICTIVE
FOR SELECT USING (
    memory_id IS NULL OR current_user = 'role_migration_owner' OR EXISTS (
        SELECT FROM private.memory_records AS memory
        WHERE memory.tenant_id = observations.tenant_id AND memory.memory_id = observations.memory_id
          AND memory.status <> 'revoked'
    )
);

CREATE POLICY observations_payload_immutable ON private.observations AS RESTRICTIVE
FOR UPDATE USING (raw_payload IS NULL) WITH CHECK (raw_payload IS NULL);
