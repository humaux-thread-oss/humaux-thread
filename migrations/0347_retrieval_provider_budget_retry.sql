CREATE OR REPLACE FUNCTION ops.reserve_retrieval_provider_budget(
  p_tenant_id uuid,
  p_model_call_id uuid,
  p_provider_id text,
  p_model_id text,
  p_region text,
  p_purpose text,
  p_estimated_tokens bigint,
  p_ttl_micros bigint
) RETURNS TABLE(reservation_id uuid, reserved_at timestamptz, expires_at timestamptz, status text)
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog AS $$
DECLARE v_now timestamptz := clock_timestamp();
DECLARE v_locked_now timestamptz;
DECLARE v_expires_at timestamptz;
DECLARE v_config_purpose text;
DECLARE v_existing ops.retrieval_provider_budget_reservations%ROWTYPE;
DECLARE v_ledger ops.model_call_ledger%ROWTYPE;
DECLARE v_limit_ids uuid[];
DECLARE v_rechecked_ids uuid[];
DECLARE v_limit control.retrieval_provider_admission_limits%ROWTYPE;
DECLARE v_tokens bigint;
DECLARE v_requests bigint;
DECLARE v_first_expiry timestamptz;
DECLARE v_retry_at timestamptz;
DECLARE v_global_count integer;
DECLARE v_region_count integer;
DECLARE v_tenant_count integer;
DECLARE v_purpose_count integer;
BEGIN
  IF session_user <> 'role_retrieval_worker' THEN
    RAISE EXCEPTION 'provider budget reserve requires role_retrieval_worker LOGIN' USING ERRCODE = 'insufficient_privilege';
  END IF;
  IF NULLIF(current_setting('humaux.tenant_id', true), '') IS DISTINCT FROM p_tenant_id::text THEN
    RAISE EXCEPTION 'provider budget reserve tenant context mismatch' USING ERRCODE = 'insufficient_privilege';
  END IF;
  PERFORM set_config('humaux.tenant_id', p_tenant_id::text, true);
  IF p_tenant_id IS NULL OR p_model_call_id IS NULL OR p_estimated_tokens IS NULL OR p_ttl_micros IS NULL OR p_estimated_tokens <= 0 OR p_ttl_micros <= 0
     OR NULLIF(btrim(p_provider_id), '') IS NULL OR NULLIF(btrim(p_model_id), '') IS NULL
     OR NULLIF(btrim(p_region), '') IS NULL OR p_purpose IS NULL OR p_purpose NOT IN ('embedding', 'rerank')
  THEN RAISE EXCEPTION 'invalid provider budget reservation input' USING ERRCODE = 'P0003'; END IF;
  v_config_purpose := CASE p_purpose WHEN 'embedding' THEN 'RETRIEVAL_EMBEDDING' ELSE 'RETRIEVAL_RERANK' END;
  -- This two-int advisory namespace is distinct from the 64-bit limit locks below.  Every
  -- reserve call takes it first, so concurrent identical calls replay one durable row.
  PERFORM pg_advisory_xact_lock(
    hashtext(p_tenant_id::text),
    hashtext(p_model_call_id::text)
  );
  SELECT * INTO v_existing FROM ops.retrieval_provider_budget_reservations
    WHERE tenant_id = p_tenant_id AND model_call_id = p_model_call_id FOR UPDATE;
  IF FOUND THEN
    IF v_existing.provider_id IS DISTINCT FROM p_provider_id OR v_existing.model_id IS DISTINCT FROM p_model_id
       OR v_existing.region IS DISTINCT FROM p_region OR v_existing.purpose IS DISTINCT FROM p_purpose
       OR v_existing.requested_tokens IS DISTINCT FROM p_estimated_tokens OR v_existing.ttl_micros IS DISTINCT FROM p_ttl_micros
    THEN RAISE EXCEPTION 'provider budget reservation replay identity mismatch' USING ERRCODE = 'P0003'; END IF;
    RETURN QUERY SELECT v_existing.reservation_id, v_existing.reserved_at, v_existing.expires_at, v_existing.status;
    RETURN;
  END IF;
  SELECT * INTO v_ledger FROM ops.model_call_ledger
    WHERE tenant_id = p_tenant_id AND model_call_id = p_model_call_id FOR KEY SHARE;
  IF NOT FOUND OR v_ledger.status <> 'RESERVED' OR v_ledger.provider IS DISTINCT FROM p_provider_id
     OR v_ledger.model IS DISTINCT FROM p_model_id OR v_ledger.purpose IS DISTINCT FROM p_purpose
  THEN RAISE EXCEPTION 'provider budget requires matching RESERVED ModelCallLedger' USING ERRCODE = 'P0003'; END IF;
  SELECT array_agg(limit_id ORDER BY limit_id) INTO v_limit_ids FROM control.retrieval_provider_admission_limits l
   WHERE l.provider_id = p_provider_id AND l.effective_from <= v_now AND (l.effective_to IS NULL OR l.effective_to > v_now)
     AND ((l.tenant_id IS NULL AND l.region IS NULL AND l.purpose IS NULL)
       OR (l.tenant_id IS NULL AND l.region = p_region AND l.purpose IS NULL)
       OR (l.tenant_id = p_tenant_id AND l.region IS NULL AND l.purpose IS NULL)
       OR (l.tenant_id = p_tenant_id AND l.region IS NULL AND l.purpose = v_config_purpose));
  FOR v_limit IN SELECT l.* FROM control.retrieval_provider_admission_limits l WHERE l.limit_id = ANY(v_limit_ids) ORDER BY l.limit_id LOOP
    PERFORM pg_advisory_xact_lock(hashtextextended(v_limit.limit_id::text, 0));
  END LOOP;
  v_locked_now := clock_timestamp();
  SELECT array_agg(limit_id ORDER BY limit_id) INTO v_rechecked_ids FROM control.retrieval_provider_admission_limits l
   WHERE l.provider_id = p_provider_id AND l.effective_from <= v_locked_now AND (l.effective_to IS NULL OR l.effective_to > v_locked_now)
     AND ((l.tenant_id IS NULL AND l.region IS NULL AND l.purpose IS NULL)
       OR (l.tenant_id IS NULL AND l.region = p_region AND l.purpose IS NULL)
       OR (l.tenant_id = p_tenant_id AND l.region IS NULL AND l.purpose IS NULL)
       OR (l.tenant_id = p_tenant_id AND l.region IS NULL AND l.purpose = v_config_purpose));
  IF v_rechecked_ids IS DISTINCT FROM v_limit_ids THEN
    RAISE EXCEPTION 'provider budget active limits changed during admission' USING ERRCODE = 'P0003';
  END IF;
  SELECT
    count(*) FILTER (WHERE l.tenant_id IS NULL AND l.region IS NULL AND l.purpose IS NULL),
    count(*) FILTER (WHERE l.tenant_id IS NULL AND l.region = p_region AND l.purpose IS NULL),
    count(*) FILTER (WHERE l.tenant_id = p_tenant_id AND l.region IS NULL AND l.purpose IS NULL),
    count(*) FILTER (WHERE l.tenant_id = p_tenant_id AND l.region IS NULL AND l.purpose = v_config_purpose)
  INTO v_global_count, v_region_count, v_tenant_count, v_purpose_count
  FROM control.retrieval_provider_admission_limits l WHERE l.limit_id = ANY(v_limit_ids);
  IF v_global_count <> 1 OR v_region_count <> 1 OR v_tenant_count <> 1 OR v_purpose_count <> 1 THEN
    RAISE EXCEPTION 'provider budget requires one active limit for each canonical tier' USING ERRCODE = 'P0003';
  END IF;
  FOR v_limit IN SELECT l.* FROM control.retrieval_provider_admission_limits l WHERE l.limit_id = ANY(v_limit_ids) ORDER BY l.limit_id LOOP
    IF p_estimated_tokens > v_limit.tpm_limit OR v_limit.rpm_limit < 1 THEN
      RAISE EXCEPTION 'provider budget exceeded' USING ERRCODE = 'P0002';
    END IF;
    SELECT coalesce(sum(a.tokens), 0), coalesce(sum(a.requests), 0),
           min(r.reserved_at) + interval '60 seconds'
      INTO v_tokens, v_requests, v_first_expiry
      FROM ops.retrieval_provider_budget_allocations a
      JOIN ops.retrieval_provider_budget_reservations r ON r.tenant_id = a.tenant_id AND r.reservation_id = a.reservation_id
      WHERE a.limit_id = v_limit.limit_id AND r.reserved_at > v_locked_now - interval '60 seconds'
        AND r.status IN ('RESERVED', 'CONSUMED');
    IF v_tokens::numeric + p_estimated_tokens::numeric > v_limit.tpm_limit::numeric
       OR v_requests::numeric + 1 > v_limit.rpm_limit::numeric
    THEN v_retry_at := greatest(v_retry_at, v_first_expiry);
    END IF;
  END LOOP;
  IF v_retry_at IS NOT NULL THEN
    RAISE EXCEPTION 'provider budget exceeded'
      USING ERRCODE = 'P0002',
            DETAIL = 'humaux_provider_retry_ms=' ||
              ceil(extract(epoch FROM (v_retry_at - v_locked_now)) * 1000)::bigint;
  END IF;
  v_expires_at := v_locked_now + p_ttl_micros * interval '1 microsecond';
  INSERT INTO ops.retrieval_provider_budget_reservations
    (tenant_id, model_call_id, provider_id, model_id, region, purpose, requested_tokens, ttl_micros, reserved_at, expires_at, status)
  VALUES (p_tenant_id, p_model_call_id, p_provider_id, p_model_id, p_region, p_purpose, p_estimated_tokens, p_ttl_micros, v_locked_now, v_expires_at, 'RESERVED')
  RETURNING retrieval_provider_budget_reservations.reservation_id INTO reservation_id;
  FOR v_limit IN SELECT l.* FROM control.retrieval_provider_admission_limits l WHERE l.limit_id = ANY(v_limit_ids) ORDER BY l.limit_id LOOP
    INSERT INTO ops.retrieval_provider_budget_allocations
      (tenant_id, reservation_id, limit_id, tier, limit_provider_id, limit_tenant_id, limit_region, limit_purpose, limit_tpm_limit, limit_rpm_limit, tokens, requests, reserved_at)
    VALUES (
      p_tenant_id, reservation_id, v_limit.limit_id,
      CASE
        WHEN v_limit.tenant_id IS NULL AND v_limit.region IS NULL AND v_limit.purpose IS NULL THEN 'GLOBAL'
        WHEN v_limit.tenant_id IS NULL AND v_limit.region = p_region AND v_limit.purpose IS NULL THEN 'REGION'
        WHEN v_limit.tenant_id = p_tenant_id AND v_limit.region IS NULL AND v_limit.purpose IS NULL THEN 'TENANT'
        ELSE 'PURPOSE'
      END,
      v_limit.provider_id, v_limit.tenant_id, v_limit.region, v_limit.purpose,
      v_limit.tpm_limit, v_limit.rpm_limit, p_estimated_tokens, 1, v_locked_now
    );
  END LOOP;
  reserved_at := v_locked_now; expires_at := v_expires_at; status := 'RESERVED'; RETURN NEXT;
END;
$$;
