ALTER TABLE coord.task_runs
    ADD COLUMN lookup_published_items bigint NOT NULL DEFAULT 0 CHECK (lookup_published_items >= 0),
    ADD COLUMN lookup_published_token_bound bigint NOT NULL DEFAULT 0 CHECK (lookup_published_token_bound >= 0);
