-- §11.10 / §61: admit census jobs through the existing role-scoped claim door.
-- #170 schedules these jobs with NULL next_retry_at. Only that kind treats NULL as due.
CREATE OR REPLACE FUNCTION ops.claim_derived_work(
  p_job_types text[], p_lease_owner text, p_lease_seconds double precision, p_limit bigint
) RETURNS SETOF ops.jobs
LANGUAGE plpgsql
VOLATILE
SECURITY DEFINER
SET search_path = pg_catalog
AS $$
BEGIN
  IF p_limit <= 0 OR p_lease_seconds <= 0 OR p_lease_owner IS NULL
     OR length(btrim(p_lease_owner)) = 0 THEN
    RAISE EXCEPTION 'invalid derived work claim' USING ERRCODE = '22023';
  END IF;
  IF p_job_types IS NULL OR array_length(p_job_types, 1) IS NULL
     OR NOT (p_job_types <@ ARRAY['DERIVED_DISTILL', 'DERIVED_CONSOLIDATE', 'GROUNDING_RECHECK']) THEN
    RAISE EXCEPTION 'unknown derived job type' USING ERRCODE = '23514';
  END IF;
  IF 'DERIVED_DISTILL' = ANY (p_job_types) THEN
    RAISE EXCEPTION 'DERIVED_DISTILL is claimed only by ops.claim_derived_work_v2 (ADR-0058)'
      USING ERRCODE = '23514';
  END IF;
  RETURN QUERY
  WITH picked AS (
    SELECT j.job_id
    FROM ops.jobs j
    WHERE j.job_type = ANY (p_job_types)
      AND ((j.status IN ('PENDING', 'RETRY_WAIT') AND j.next_retry_at <= clock_timestamp())
           OR (j.job_type = 'GROUNDING_RECHECK' AND j.status = 'PENDING' AND j.next_retry_at IS NULL)
           OR (j.status = 'PROCESSING' AND j.lease_expires_at < clock_timestamp()))
    ORDER BY j.priority DESC, j.next_retry_at, j.created_at
    FOR UPDATE SKIP LOCKED
    LIMIT p_limit
  )
  UPDATE ops.jobs j
  SET status = 'PROCESSING',
      lease_owner = p_lease_owner,
      lease_expires_at = clock_timestamp() + make_interval(secs => p_lease_seconds),
      attempt = j.attempt + 1
  FROM picked
  WHERE j.job_id = picked.job_id
    -- Recheck eligibility on the row being updated (ADR-0036 D4).
    AND j.job_type = ANY (p_job_types)
    AND ((j.status IN ('PENDING', 'RETRY_WAIT') AND j.next_retry_at <= clock_timestamp())
         OR (j.job_type = 'GROUNDING_RECHECK' AND j.status = 'PENDING' AND j.next_retry_at IS NULL)
         OR (j.status = 'PROCESSING' AND j.lease_expires_at < clock_timestamp()))
  RETURNING j.*;
END;
$$;

COMMENT ON FUNCTION ops.claim_derived_work(text[], text, double precision, bigint) IS
  'ADR-0036 / ADR-0058 / §11.10: claim DERIVED_CONSOLIDATE and GROUNDING_RECHECK with SKIP LOCKED. DERIVED_DISTILL stays on v2. EXECUTE: role_consolidation_worker only.';
