-- §6.1.1 / CORE-D08A: the background Evidence locator policy (0145) must not authorize payload reads.
CREATE POLICY observations_source_visibility ON private.observations AS RESTRICTIVE
FOR SELECT
USING (EXISTS (
    SELECT FROM private.evidence_objects AS source
    WHERE source.tenant_id = observations.tenant_id
      AND source.tenant_id = NULLIF(current_setting('humaux.tenant_id', true), '')::uuid
      AND source.evidence_id = observations.evidence_id
      AND (current_user = 'role_migration_owner' OR private.visibility_allowed(
          source.visibility_class, true,
          source.visibility_user_id = NULLIF(current_setting('humaux.user_id', true), '')::uuid,
          -- §6.1.1: bind the actor here as well as in 0162 so Observation reads do not depend on membership RLS.
          EXISTS (
              SELECT FROM control.workspace_memberships AS membership
              WHERE membership.tenant_id = source.tenant_id
                AND membership.workspace_id = source.visibility_workspace_id
                AND membership.user_id = NULLIF(current_setting('humaux.user_id', true), '')::uuid
                AND membership.state = 'ACTIVE'
          )
      ))
));
