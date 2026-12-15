-- #324: no legacy writer could establish knowledge ownership. Recheck under the DDL locks.
LOCK TABLE ops.backup_receipts, ops.backup_sets IN ACCESS EXCLUSIVE MODE;

DO $$
BEGIN
  IF EXISTS (SELECT FROM ops.backup_receipts WHERE backup_type = 'knowledge' AND outcome = 'VERIFIED') THEN
    RAISE EXCEPTION '0366: legacy knowledge verification requires independent registration evidence'
      USING ERRCODE = '23514';
  END IF;
END
$$;

ALTER TABLE ops.backup_sets
  ADD COLUMN is_knowledge boolean NOT NULL DEFAULT false,
  ADD CONSTRAINT backup_sets_label_kind_unique UNIQUE (backup_label, is_knowledge);

-- 0234 still checks the digest. MATCH SIMPLE leaves failure diagnostics unbound to a kind.
ALTER TABLE ops.backup_receipts
  ADD COLUMN verified_is_knowledge boolean GENERATED ALWAYS AS (
    CASE WHEN outcome = 'VERIFIED' THEN backup_type = 'knowledge' END
  ) STORED,
  ADD CONSTRAINT backup_receipts_verified_set_kind_fk
    FOREIGN KEY (backup_label, verified_is_knowledge)
    REFERENCES ops.backup_sets (backup_label, is_knowledge);
