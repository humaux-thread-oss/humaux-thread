DO $$
DECLARE
  tenant uuid := uuidv7();
  owner_id uuid := uuidv7();
  workspace uuid := uuidv7();
  session uuid;
  second_user uuid := uuidv7();
  second_tenant uuid := uuidv7();
  visibility text;
  constraint_hit text;
  start_at timestamptz := statement_timestamp();
BEGIN
  INSERT INTO control.tenants (tenant_id, name)
    VALUES (tenant, 'forced privacy fixture'), (second_tenant, 'other tenant');
  INSERT INTO control.users (user_id) VALUES (owner_id), (second_user);
  INSERT INTO control.memberships (tenant_id, user_id, role, state)
    VALUES (tenant, owner_id, 'OWNER', 'ACTIVE'), (tenant, second_user, 'MEMBER', 'ACTIVE'),
           (second_tenant, owner_id, 'OWNER', 'ACTIVE');
  INSERT INTO control.workspaces (tenant_id, workspace_id, name) VALUES (tenant, workspace, 'fixture');
  INSERT INTO control.workspace_memberships (tenant_id, workspace_id, user_id, role)
    VALUES (tenant, workspace, owner_id, 'OWNER');
  PERFORM set_config('humaux.tenant_id', tenant::text, true);
  PERFORM set_config('humaux.user_id', owner_id::text, true);
  SET LOCAL ROLE role_gateway;
  FOREACH visibility IN ARRAY ARRAY['USER_PRIVATE','WORKSPACE_SHARED','TENANT_SHARED'] LOOP
    INSERT INTO private.upload_sessions
      (tenant_id, owner_user_id, received_at, deadline_at, nonce, visibility_class, visibility_workspace_id)
    VALUES (tenant, owner_id, start_at, start_at + interval '24 hours', uuidv7(), visibility,
            CASE WHEN visibility = 'WORKSPACE_SHARED' THEN workspace END)
    RETURNING session_id INTO session;

    IF visibility = 'USER_PRIVATE' THEN
      UPDATE private.upload_sessions SET state = 'ACCEPTED', media_kind = 'IMAGE' WHERE session_id = session;
    ELSE
      BEGIN
        UPDATE private.upload_sessions SET state = 'ACCEPTED', media_kind = 'IMAGE' WHERE session_id = session;
        RAISE EXCEPTION 'G-M17-7: % screenshot accepted', visibility;
      EXCEPTION WHEN check_violation THEN
        GET STACKED DIAGNOSTICS constraint_hit = CONSTRAINT_NAME;
        IF constraint_hit <> 'upload_session_image_private' THEN RAISE; END IF;
      END;
      UPDATE private.upload_sessions SET state = 'ACCEPTED', media_kind = 'PDF' WHERE session_id = session;
    END IF;
  END LOOP;
  IF (SELECT count(*) FROM private.upload_sessions) <> 3 THEN
    RAISE EXCEPTION 'gateway owner cannot read own sessions';
  END IF;
  PERFORM set_config('humaux.user_id', second_user::text, true);
  IF EXISTS (SELECT FROM private.upload_sessions) THEN
    RAISE EXCEPTION 'same-tenant non-owner read an upload session';
  END IF;
  PERFORM set_config('humaux.user_id', owner_id::text, true);
  PERFORM set_config('humaux.tenant_id', second_tenant::text, true);
  IF EXISTS (SELECT FROM private.upload_sessions) THEN
    RAISE EXCEPTION 'other tenant read an upload session';
  END IF;
  PERFORM set_config('humaux.tenant_id', '', true);
  IF EXISTS (SELECT FROM private.upload_sessions) THEN
    RAISE EXCEPTION 'missing scope read an upload session';
  END IF;
  RESET ROLE;
END
$$;
