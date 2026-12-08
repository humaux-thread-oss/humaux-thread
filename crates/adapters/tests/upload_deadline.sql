DO $$
DECLARE
  tenant uuid := uuidv7();
  owner_id uuid := uuidv7();
  session uuid;
  start_at timestamptz := statement_timestamp() - interval '1 hour';
  hours integer;
  constraint_hit text;
  expired_at timestamptz := statement_timestamp() - interval '25 hours';
BEGIN
  PERFORM set_config('TimeZone', 'America/New_York', true);
  INSERT INTO control.tenants (tenant_id, name) VALUES (tenant, 'session deadline fixture');
  INSERT INTO control.users (user_id) VALUES (owner_id);
  INSERT INTO control.memberships (tenant_id, user_id, role, state)
    VALUES (tenant, owner_id, 'OWNER', 'ACTIVE');
  FOREACH hours IN ARRAY ARRAY[24,72] LOOP
    INSERT INTO private.upload_sessions
      (tenant_id, owner_user_id, received_at, deadline_at, review_window, nonce, visibility_class)
    VALUES (tenant, owner_id, start_at, start_at + hours * interval '1 hour', hours = 72,
            uuidv7(), 'USER_PRIVATE')
    RETURNING session_id INTO session;

    UPDATE private.upload_sessions SET state = 'ACCEPTED', media_kind = 'PDF' WHERE session_id = session;
    UPDATE private.upload_sessions SET state = 'WAITING' WHERE session_id = session;
    BEGIN
      UPDATE private.upload_sessions
        SET received_at = received_at + interval '1 hour',
            deadline_at = deadline_at + interval '1 hour' WHERE session_id = session;
      RAISE EXCEPTION 'C-6: WAITING shifted the received_at and deadline_at pair';
    EXCEPTION WHEN check_violation THEN
      GET STACKED DIAGNOSTICS constraint_hit = CONSTRAINT_NAME;
      IF constraint_hit <> 'upload_session_identity_immutable' THEN RAISE; END IF;
    END;
    IF NOT EXISTS (SELECT FROM private.upload_sessions
                   WHERE session_id = session AND state = 'WAITING'
                     AND deadline_at = start_at + hours * interval '1 hour') THEN
      RAISE EXCEPTION 'C-6: WAITING failed to preserve the root deadline';
    END IF;
  END LOOP;

  FOREACH hours IN ARRAY ARRAY[-1,0,23,25,72,168,169] LOOP
    BEGIN
      INSERT INTO private.upload_sessions
        (tenant_id, owner_user_id, received_at, deadline_at, nonce, visibility_class)
      VALUES (tenant, owner_id, start_at, start_at + hours * interval '1 hour',
              uuidv7(), 'USER_PRIVATE');
      RAISE EXCEPTION 'C-6: accepted % hours without review opt-in', hours;
    EXCEPTION WHEN check_violation THEN
      GET STACKED DIAGNOSTICS constraint_hit = CONSTRAINT_NAME;
      IF constraint_hit <> 'upload_session_deadline' THEN RAISE; END IF;
    END;
  END LOOP;

  INSERT INTO private.upload_sessions
    (tenant_id, owner_user_id, received_at, deadline_at, nonce, visibility_class)
  VALUES (tenant, owner_id, expired_at, expired_at + interval '24 hours', uuidv7(), 'USER_PRIVATE')
  RETURNING session_id INTO session;
  BEGIN
    UPDATE private.upload_sessions SET state = 'ACCEPTED', media_kind = 'TEXT' WHERE session_id = session;
    RAISE EXCEPTION 'expired quarantine advanced to ACCEPTED';
  EXCEPTION WHEN check_violation THEN
    GET STACKED DIAGNOSTICS constraint_hit = CONSTRAINT_NAME;
    IF constraint_hit <> 'upload_session_live_deadline' THEN RAISE; END IF;
  END;
  UPDATE private.upload_sessions SET state = 'EXPIRED', nonce = NULL WHERE session_id = session;
END
$$;
