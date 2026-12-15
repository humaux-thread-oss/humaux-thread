//! `maintenance::tests::knowledge_export` — validate a logical export with a fresh, networkless PG19 fixture.
//! Depends-on: crates=[humaux-adapters, humaux-application, postgres, serde_json, tokio, uuid]; services=[PostgreSQL(owner) r=[control.deletion_requests, control.erasure_complete_receipts, control.erasure_ledger, control.dr_identity_head, control.erasure_journal_v2_head, control.recovered_operation_keys, control.recovered_usage_keys, control.email_challenges, control.erasure_journal_v2, control.erasure_retirement_proofs, control.operation_receipts, control.partition_registry, control.usage_reservations, control.sessions, control.tenants, ops.email_outbox, ops.usage_journal, private.conversations, private.evidence_objects, private.memory_evidence, private.memory_records, private.messages, private.observations, private.processing_runs, projection.memory_vectors]
//!   w=[control.api_keys, control.audit_events, control.confirm_tokens, control.credential_pepper_state, control.deletion_requests, control.deletion_targets, control.dr_identity_journal, control.entitlement_snapshots, control.erasure_journal_v2, control.erasure_journal_v2_head, control.erasure_ledger, control.erasure_retirement_proofs, control.memberships, control.memory_automation_policies, control.operation_receipts, control.private_reasoning_domains, control.quota_windows, control.tenants, control.usage_reservations, control.user_emails, control.users, control.workspace_memberships, control.workspaces, ops.backup_sets, ops.deletion_plan_steps, ops.outbox, private.conversations, private.evidence_objects, private.events, private.memory_evidence, private.memory_records, private.messages, private.observations, private.processing_runs]
//!   x=[control.import_scratch_credential_projection, control.scratch_apply_identity, control.scratch_identity_checkpoint, control.scratch_identity_cutover, control.stage_scratch_erasure_checkpoint, control.stage_scratch_retirements, private.b2_interrupt, private.evidence_closure_fingerprint_pending, private.evidence_closure_pg_census, private.erasure_journal_v2_record_hash, private.erasure_journal_v2_target_hash], PostgreSQL(role_migration_owner) x=[control.stage_scratch_retirements], PostgreSQL(role_maintenance) x=[control.erasure_journal_record, control.issue_quota_window, control.purge_deletion_request, control.replay_erasure_journal], PostgreSQL(role_gateway) r=[ops.commit_seq_seq] w=[projection.stream_checkpoints, projection.stream_log] x=[control.assert_write_scope, control.audit_event_insert, control.deletion_request_accept, control.deletion_request_freeze], subprocess(docker)];
//!   env=[CARGO_BIN_EXE_humaux-maintenance]; modules=[adapters::email, adapters::login_repo, adapters::postgres, application::auth, application::login]
//! Called-by: [cargo-test]
//! Invariants: [the test uses only synthetic data and an ephemeral networkless container]
//! Spec: ADR-0121 D-B, D-F
#![cfg(target_os = "linux")]

use std::{process::Command, sync::Arc};

use humaux_adapters::{
    email::RecipientAllowlist, login_repo::PostgresPasswordlessLogin, postgres::RuntimeDbPool,
};
use humaux_application::{
    auth::AuthConfig,
    login::{LoginStartResponse, PasswordlessLoginPort, StartDisposition},
};

const PG19: &str =
    "postgres:19.0@sha256:bb6e70add742cd868fb62cb3b2f67d1dd2bdd2b65a521e778420748753687c60";

const REHEARSAL: &str = r#"
root=$(mktemp -d /tmp/dr01a.XXXXXX)
mkdir -m 700 "$root/source" "$root/output"
initdb -D "$root/data" --auth=trust --locale-provider=libc --lc-collate=en_US.utf8 --lc-ctype=en_US.utf8 >/dev/null
pg_ctl -D "$root/data" -l "$root/source.log" -o "-h '' -k $root/source" -w start >/dev/null
export PGHOST="$root/source" PGUSER=postgres
export PGDATABASE=humaux_thread_ci_dr01a
createdb "$PGDATABASE"
psql -v ON_ERROR_STOP=1 -c "COMMENT ON DATABASE humaux_thread_ci_dr01a IS 'humaux-dr-01a-synthetic'"
/maintenance migrate --dev-placeholder-roles --dsn "host=$PGHOST user=postgres dbname=$PGDATABASE"
psql -v ON_ERROR_STOP=1 <<'SQL'
WITH tenants AS (
    INSERT INTO control.tenants(name) VALUES ('synthetic-a'), ('synthetic-b') RETURNING tenant_id
), conversations AS (
    INSERT INTO private.conversations(tenant_id) SELECT tenant_id FROM tenants RETURNING tenant_id, conversation_id
)
INSERT INTO private.messages(tenant_id, conversation_id) SELECT tenant_id, conversation_id FROM conversations;
SQL
assert_no_current() {
    bash -ec 'test ! -e "$1"; test ! -L "$1"' bash "$root/output/current"
}
for shape in regular dangling live; do
    case "$shape" in
        regular) touch "$root/output/current" ;;
        dangling) ln -s missing "$root/output/current" ;;
        live) mkdir "$root/output/link-target"; ln -s link-target "$root/output/current" ;;
    esac
    if assert_no_current; then
        echo "R42 current guard accepted $shape" >&2
        exit 1
    fi
    unlink "$root/output/current"
done
assert_previous() {
    readlink -z "$root/output/current" > "$root/current-pointer"
    cmp -s "$root/expected-pointer" "$root/current-pointer"
    cmp -s "$root/expected-marker" "$root/output/current/VERIFIED"
    test "$(find "$root/output" -name VERIFIED)" = "$root/output/previous/VERIFIED"
    test "$(find "$root/output" -name manifest.json | sort)" = "$manifests"
}

mkdir "$root/bin"
real_dump=$(command -v pg_dump)
cat > "$root/bin/pg_dump" <<SH
#!/bin/sh
case " \$* " in
  *" --snapshot="*) psql -v ON_ERROR_STOP=1 -c "INSERT INTO control.tenants(name) VALUES ('concurrent-writer')" >&2 ;;
esac
exec "$real_dump" "\$@"
SH
chmod +x "$root/bin/pg_dump"
PATH="$root/bin:$PATH" /maintenance backup export --socket "$PGHOST" --database "$PGDATABASE" --output-root "$root/output" > "$root/result"
cat "$root/result"
grep -q '"outcome":"SCRATCH_CHECKED"' "$root/result"
manifest=$(find "$root/output" -name manifest.json)
test -n "$manifest"
grep -q '"control.tenants":3' "$manifest"
grep -q '"private.messages":2' "$manifest"
test "$(psql -Atc "SELECT count(*) FROM control.partition_registry WHERE table_key='USAGE_JOURNAL' AND state='ATTACHED'")" = 2
grep -q '"partition_months":\[\[' "$manifest"
grep -q '"MESSAGES"' "$manifest"
test "$(grep -c '"USAGE_JOURNAL"' "$manifest")" -eq 0
test "$(psql -Atc 'SELECT count(*) FROM control.tenants')" = 4
assert_no_current
test -z "$(find "$root/output" -name VERIFIED)"
mkdir "$root/output/previous"
printf '%s\n' original-marker > "$root/expected-marker"
printf 'previous\0' > "$root/expected-pointer"
cp "$root/expected-marker" "$root/output/previous/VERIFIED"
ln -s previous "$root/output/current"
/maintenance backup export --socket "$PGHOST" --database "$PGDATABASE" --output-root "$root/output" > "$root/current-result"
grep -q '"outcome":"SCRATCH_CHECKED"' "$root/current-result"
manifests=$(find "$root/output" -name manifest.json | sort)
test "$(find "$root/output" -name manifest.json | wc -l)" -eq 2
assert_previous
mkdir "$root/drift"
cat > "$root/drift/pg_dump" <<SH
#!/bin/bash
set -e
args=()
for arg; do
    case "\$arg" in
        --snapshot=*) psql -v ON_ERROR_STOP=1 -c "INSERT INTO control.tenants(name) VALUES ('different-snapshot')" >&2 ;;
        *) args+=("\$arg") ;;
    esac
done
exec "$real_dump" "\${args[@]}"
SH
chmod +x "$root/drift/pg_dump"
if PATH="$root/drift:$PATH" /maintenance backup export --socket "$PGHOST" --database "$PGDATABASE" --output-root "$root/output" > "$root/drift-out" 2>&1; then
    exit 1
fi
cat "$root/drift-out"
grep -q 'scratch counts differ from exported snapshot' "$root/drift-out"
assert_previous
echo 'G-M23-6 separate snapshot rejected'
# G-M23-2/4: a filtered dump or a changed data-table set must leave the prior export intact.
mkdir "$root/scope"
cat > "$root/scope/pg_dump" <<SH
#!/bin/bash
set -e
mapfile -t extra < "$root/scope/args"
exec "$real_dump" "\$@" "\${extra[@]}"
SH
chmod +x "$root/scope/pg_dump"
refuse_dump() {
    local reason="$1"
    shift
    printf '%s\n' "$@" > "$root/scope/args"
    if PATH="$root/scope:$PATH" /maintenance backup export --socket "$PGHOST" --database "$PGDATABASE" --output-root "$root/output" > "$root/scope/out" 2>&1; then
        echo "unexpectedly accepted dump with $*" >&2
        exit 1
    fi
    cat "$root/scope/out"
    grep -Fq "$reason" "$root/scope/out"
    assert_previous
}
refuse_dump 'dump TOC differs from catalog data relations' --table=projection.memory_vectors
refuse_dump 'dump TOC differs from catalog data relations' --exclude-table=private.memory_evidence
refuse_dump 'scratch counts differ from exported snapshot' --role=pg_read_all_data --enable-row-security
echo 'G-M23-2 RLS-filtered dump rejected'
real_restore=$(command -v pg_restore)
mkdir "$root/truncate"
cat > "$root/truncate/pg_restore" <<SH
#!/bin/bash
set -e
if [ "\$1" = "--list" ]; then
    "$real_restore" "\$@"
    file=\$(find "\$2" -name '*.dat.zst' -size +1c -print -quit)
    test -n "\$file"
    cp "\$file" "$root/truncated-original"
    printf '%s\n' "\$file" > "$root/truncated-path"
    truncate -s 1 "\$file"
    test "\$(wc -c < "\$file")" -eq 1
    exit 0
fi
case " \$* " in
    *" --data-only "*)
        cp "$root/truncated-original" "\$(cat "$root/truncated-path")" ;;
esac
exec "$real_restore" "\$@"
SH
chmod +x "$root/truncate/pg_restore"
if PATH="$root/truncate:$PATH" /maintenance backup export --socket "$PGHOST" --database "$PGDATABASE" --output-root "$root/output" > "$root/truncated-out" 2>&1; then
    echo 'R42 integrity assertion: truncated snapshot incorrectly accepted' >&2
    cat "$root/truncated-out"
    exit 1
fi
cat "$root/truncated-out"
grep -q 'export digest or size differs' "$root/truncated-out"
test -s "$root/truncated-path"
assert_previous

mkdir "$root/corrupt"
cat > "$root/corrupt/pg_restore" <<SH
#!/bin/sh
"$real_restore" "\$@" || exit \$?
if [ "\$1" = "--list" ]; then
    printf x >> "\$2/toc.dat"
fi
SH
chmod +x "$root/corrupt/pg_restore"
if PATH="$root/corrupt:$PATH" /maintenance backup export --socket "$PGHOST" --database "$PGDATABASE" --output-root "$root/output" > "$root/corrupt-out" 2>&1; then
    exit 1
fi
cat "$root/corrupt-out"
grep -q 'export digest or size differs' "$root/corrupt-out"
assert_previous
mkdir "$root/orphan"
cat > "$root/orphan/pg_restore" <<SH
#!/bin/bash
set -e
"$real_restore" "\$@"
case " \$* " in
    *" --data-only "*)
        psql -v ON_ERROR_STOP=1 <<'SQL'
BEGIN;
SET LOCAL session_replication_role = replica;
UPDATE private.messages SET conversation_id = 'dddddddd-0000-4000-8000-000000000001'
WHERE message_id = (SELECT message_id FROM private.messages ORDER BY message_id LIMIT 1);
COMMIT;
SELECT 1 / (count(*) = 2)::int FROM private.messages;
SQL
        ;;
esac
SH
chmod +x "$root/orphan/pg_restore"
if PATH="$root/orphan:$PATH" /maintenance backup export --socket "$PGHOST" --database "$PGDATABASE" --output-root "$root/output" > "$root/orphan-out" 2>&1; then
    echo 'R42 FK assertion: count-preserving orphan incorrectly accepted' >&2
    exit 1
fi
cat "$root/orphan-out"
grep -q 'scratch orphan violates messages_conversation_id_fkey' "$root/orphan-out"
assert_previous
echo 'G-M23-3b R42 count-preserving message orphan rejected'

# G-M23-4: retain the table and let the real snapshot count and hash its empty data.
psql -Xqv ON_ERROR_STOP=1 <<'SQL'
BEGIN;
SELECT tenant_id AS tenant FROM control.tenants WHERE name='synthetic-a' \gset
INSERT INTO control.private_reasoning_domains(tenant_id,name) VALUES (:'tenant','provenance')
RETURNING reasoning_domain_id AS domain \gset
INSERT INTO private.evidence_objects(tenant_id,evidence_kind,payload_sha256,data_class,
    origin_class,visibility_class,reasoning_domain_id)
VALUES (:'tenant','EVENT',sha256('{}'::bytea),'INTERNAL','DirectUserInput','TENANT_SHARED',:'domain')
RETURNING evidence_id AS evidence \gset
INSERT INTO private.events(event_id,event_kind,payload) VALUES (:'evidence','MANUAL_NOTE','{}');
INSERT INTO private.memory_records(tenant_id,memory_type,content,visibility_class,
    authority_class,confidence,status,asserted_at,epistemic_status)
VALUES (:'tenant','NOTE','{"title":"synthetic provenance"}','TENANT_SHARED',
    'PrivateKnowledge',0.9,'active',now(),'SOURCE_REPORTED')
RETURNING memory_id AS memory \gset
INSERT INTO private.memory_evidence(memory_id,evidence_id,role,grounding_mode)
VALUES (:'memory',:'evidence','PRIMARY','SNAPSHOT');
COMMIT;
SQL
export_seed() {
    /maintenance backup export --socket "$PGHOST" --database "$PGDATABASE" --output-root "$root/output"
}
provenance_counts() {
    psql -XAtv ON_ERROR_STOP=1 -c "SELECT (SELECT count(*) FROM private.memory_records),
        (SELECT count(*) FROM private.evidence_objects), (SELECT count(*) FROM private.memory_evidence)"
}
test "$(provenance_counts)" = '1|1|1'
export_seed > "$root/provenance-complete"
grep -Fq '"outcome":"SCRATCH_CHECKED"' "$root/provenance-complete"
cat "$root/provenance-complete"
echo 'G-M23-4 complete seed: scratch checked (1|1|1)'
manifests=$(find "$root/output" -name manifest.json | sort)
assert_previous
psql -Xqv ON_ERROR_STOP=1 -c 'COPY private.memory_evidence TO STDOUT' > "$root/complete-link"
psql -Xqv ON_ERROR_STOP=1 -c 'DELETE FROM private.memory_evidence'
test "$(provenance_counts)" = '1|1|0'
echo 'G-M23-4 missing-link seed: 1|1|0'
rc=0
export_seed > "$root/provenance-missing" 2>&1 || rc=$?
cat "$root/provenance-missing"
readlink -z "$root/output/current" > "$root/current-pointer"
cmp "$root/expected-pointer" "$root/current-pointer"
cmp "$root/expected-marker" "$root/output/current/VERIFIED"
test "$(find "$root/output" -name VERIFIED)" = "$root/output/previous/VERIFIED"
echo 'G-M23-4 old current and sole VERIFIED marker unchanged'
if [ "$rc" -eq 0 ]; then
    echo 'G-M23-4 provenance assertion: scratch accepted a Memory with no private.memory_evidence link' >&2
    exit 1
fi
if ! grep -Fq 'no private.memory_evidence link' "$root/provenance-missing"; then
    echo 'G-M23-4 provenance assertion: scratch failed without a provenance diagnostic' >&2
    exit 1
fi
assert_previous
echo 'G-M23-4 rejected candidate left no new manifest'
psql -Xqv ON_ERROR_STOP=1 -c 'COPY private.memory_evidence FROM STDIN' < "$root/complete-link"
test "$(provenance_counts)" = '1|1|1'

psql -Xqv ON_ERROR_STOP=1 <<'SQL'
WITH domains AS (
    INSERT INTO control.private_reasoning_domains(tenant_id, name)
    SELECT tenant_id, 'issue-8' FROM control.tenants WHERE name IN ('synthetic-a', 'synthetic-b')
    RETURNING tenant_id, reasoning_domain_id
), sources AS (
    INSERT INTO private.evidence_objects(tenant_id, evidence_kind, payload_sha256, data_class,
        origin_class, visibility_class, reasoning_domain_id)
    SELECT tenant_id, 'EVENT', sha256(tenant_id::text::bytea), 'INTERNAL',
        'DirectUserInput', 'TENANT_SHARED', reasoning_domain_id
    FROM domains RETURNING tenant_id, evidence_id, payload_sha256
), runs AS (
    INSERT INTO private.processing_runs(tenant_id, evidence_id, processor_kind,
        processor_version, model_provider, model_id, model_revision, prompt_version, prompt_hash,
        parser_version, evidence_payload_sha256, source_hash, context_snapshot_seq, output_digest)
    SELECT tenant_id, evidence_id, 'distill', '1', 'synthetic', 'synthetic', '1', '1', 'issue-8',
        '1', ARRAY[payload_sha256], sha256(evidence_id::text::bytea), 71,
        sha256(('output-' || evidence_id::text)::bytea)
    FROM sources RETURNING tenant_id, evidence_id, processing_run_id
)
INSERT INTO private.observations(tenant_id, evidence_id, processing_run_id, processor, model, content)
SELECT tenant_id, evidence_id, processing_run_id, 'distill', 'synthetic',
       jsonb_build_object('fixture','issue-8','tenant',tenant_id)
FROM runs;
SQL
cat > "$root/issue8.sql" <<'SQL'
SET TIME ZONE 'UTC';
SELECT t.name, to_jsonb(e), to_jsonb(p), to_jsonb(o)
FROM private.observations o
JOIN private.processing_runs p USING (processing_run_id, tenant_id, evidence_id)
JOIN private.evidence_objects e USING (tenant_id, evidence_id)
JOIN control.tenants t USING (tenant_id)
WHERE o.content->>'fixture' = 'issue-8' AND p.evidence_payload_sha256 = ARRAY[e.payload_sha256]
ORDER BY t.name;
SQL
psql -XqAtv ON_ERROR_STOP=1 -f "$root/issue8.sql" > "$root/issue8-source"
test "$(wc -l < "$root/issue8-source")" -eq 2
test "$(cut -d'|' -f1 "$root/issue8-source")" = $'synthetic-a\nsynthetic-b'
mkdir "$root/issue8"
cat > "$root/issue8/pg_restore" <<SH
#!/bin/bash
set -e
"$real_restore" "\$@"
case " \$* " in
    *" --data-only "*)
        test "\$PGDATABASE" = humaux_thread_ci_candidate
        psql -XqAtv ON_ERROR_STOP=1 -f "$root/issue8.sql" > "$root/issue8-scratch"
        cmp -s "$root/issue8-source" "$root/issue8-scratch"
        if [ -f "$root/issue8-replace-parent" ]; then
            psql -XqAtv ON_ERROR_STOP=1 > "$root/issue8-mutation" <<'SQL'
BEGIN;
SET LOCAL session_replication_role = replica;
UPDATE private.processing_runs SET processing_run_id = 'dddddddd-0000-4000-8000-000000000002'
WHERE processing_run_id = (SELECT processing_run_id FROM private.processing_runs ORDER BY processing_run_id LIMIT 1);
COMMIT;
SELECT (SELECT count(*) FROM private.processing_runs),
       (SELECT count(*) FROM private.observations),
       (SELECT count(*) FROM private.observations o
        WHERE NOT EXISTS (SELECT FROM private.processing_runs p
                          WHERE p.processing_run_id = o.processing_run_id));
SQL
            grep -qxF '2|2|1' "$root/issue8-mutation"
        fi
        ;;
esac
SH
chmod +x "$root/issue8/pg_restore"
PATH="$root/issue8:$PATH" export_seed > "$root/issue8-result"
grep -Fq '"outcome":"SCRATCH_CHECKED"' "$root/issue8-result"
test "$(wc -l < "$root/issue8-scratch")" -eq 2
echo 'G-M23-3b #8 SCRATCH_CHECKED matching Evidence, Processing Run and Observation for both tenants'
manifests=$(find "$root/output" -name manifest.json | sort)
test "$(find "$root/output" -name manifest.json | wc -l)" -eq 4
assert_previous
find "$root/output" -name manifest.json -exec sha256sum {} + > "$root/issue8-manifests"
touch "$root/issue8-replace-parent"
rc=0
PATH="$root/issue8:$PATH" export_seed > "$root/issue8-orphan-out" 2>&1 || rc=$?
grep -qxF '2|2|1' "$root/issue8-mutation"
echo 'G-M23-3b #8 parents=2 observations=2 orphans=1 before audit'
if [ "$rc" -eq 0 ]; then
    echo 'G-M23-3b #8 missing processing_runs parent accepted' >&2
    exit 1
fi
grep -Fx 'humaux-maintenance: scratch orphan violates observations_processing_run_id_fkey' "$root/issue8-orphan-out"
assert_previous
sha256sum --check --status "$root/issue8-manifests"
echo 'G-M23-3b #8 missing parent rejected, old current, VERIFIED and manifests unchanged'
psql -v ON_ERROR_STOP=1 -c "COMMENT ON DATABASE humaux_thread_ci_dr01a IS NULL"
if /maintenance backup export --socket "$PGHOST" --database "$PGDATABASE" --output-root "$root/output" > "$root/guard-out" 2>&1; then
    exit 1
fi
grep -q 'explicitly marked synthetic' "$root/guard-out"
assert_previous
set +e
/maintenance backup publish > "$root/publish-out" 2>&1
rc=$?
set -e
test "$rc" = 3
grep -q 'B7' "$root/publish-out"
assert_previous
"#;

// dep: PostgreSQL(role_gateway) — confirm the synthetic request under its original scope.
const RESTRICTED: &str = r#"
root=$(mktemp -d /tmp/dr01b.XXXXXX)
chmod 755 "$root"
chmod 700 /r82-admin
chmod 755 /r82-admin/stage
trap 'find /r82-admin/stage -mindepth 1 -delete' EXIT
mkdir -m 700 "$root/source" "$root/export-auth" "$root/output" "$root/dr-auth" "$root/handoff"
mkdir -m 755 "$root/key-service"
chown postgres "$root/source" "$root/export-auth" "$root/output"
chown nobody "$root/dr-auth" "$root/handoff"
export PGHOST="$root/source" PGUSER=postgres PGDATABASE=humaux_thread_ci_dr01b
runuser -u postgres -- initdb -D "$root/source/data" --auth=trust --locale-provider=libc --lc-collate=en_US.utf8 --lc-ctype=en_US.utf8 >/dev/null
runuser -u postgres -- pg_ctl -D "$root/source/data" -l "$root/source/log" -o "-h '' -k $PGHOST" -w start >/dev/null
createdb "$PGDATABASE"
/maintenance migrate --dev-placeholder-roles --dsn "host=$PGHOST user=postgres dbname=$PGDATABASE"
psql -v ON_ERROR_STOP=1 <<'SQL'
WITH tenants AS (
    INSERT INTO control.tenants(name) VALUES ('synthetic-a'), ('synthetic-b') RETURNING tenant_id, name
)
INSERT INTO control.api_keys(tenant_id, prefix, key_hash, authorization_version, tenant_security_epoch, status)
SELECT tenant_id, name || '-verifier-witness', decode(repeat('af',32), 'hex'), 1, 0, 'ACTIVE'
FROM tenants;
INSERT INTO control.users(user_id, state) VALUES
    ('aaaaaaaa-0000-4000-8000-000000000001', 'ACTIVE'),
    ('bbbbbbbb-0000-4000-8000-000000000002', 'ACTIVE');
INSERT INTO control.user_emails(user_id, original_email, canonical_email, verified_at)
VALUES ('bbbbbbbb-0000-4000-8000-000000000002', 'cli-held@example.invalid', 'cli-held@example.invalid', now());
COMMENT ON DATABASE humaux_thread_ci_dr01b IS 'humaux-dr-01a-synthetic';
INSERT INTO control.user_emails(user_id, original_email, canonical_email, verified_at)
VALUES ('aaaaaaaa-0000-4000-8000-000000000001', 'cli-old@example.invalid', 'cli-old@example.invalid', now());
INSERT INTO control.memberships(tenant_id, user_id, role, state)
SELECT tenant_id, 'aaaaaaaa-0000-4000-8000-000000000001', 'OWNER', 'ACTIVE'
FROM control.tenants WHERE name = 'synthetic-a';
INSERT INTO control.workspaces(tenant_id, workspace_id, name)
SELECT tenant_id, 'aaaaaaaa-2000-4000-8000-000000000001', 'cli workspace'
FROM control.tenants WHERE name = 'synthetic-a';
INSERT INTO control.workspace_memberships(tenant_id, workspace_id, user_id, role)
SELECT tenant_id, workspace_id, 'aaaaaaaa-0000-4000-8000-000000000001', 'OWNER'
FROM control.workspaces WHERE workspace_id = 'aaaaaaaa-2000-4000-8000-000000000001';
SQL
version=11111111-1111-4111-8111-111111111111
other=22222222-2222-4222-8222-222222222222
source=33333333-3333-4333-8333-333333333333
pepper=44444444-4444-4444-8444-444444444444
umask 077
for key_version in "$version" "$other"; do
    openssl req -x509 -newkey rsa:2048 -noenc -subj "/CN=dr01b-$key_version" -days 1 \
        -keyout "$root/key-service/$key_version.pem" \
        -out "$root/export-auth/$key_version.crt" >/dev/null 2>&1
done
test "$(openssl x509 -noout -pubkey -in "$root/export-auth/$version.crt")" != \
    "$(openssl x509 -noout -pubkey -in "$root/export-auth/$other.crt")"
printf '"%s"' "$version" > "$root/export-auth/seal-version.json"
printf '{"deployment":"%s","epoch":0,"pepper_version":"%s","previous_pepper":false,"rotating":false}' "$source" "$pepper" > "$root/export-auth/binding.json"
cp "$root/export-auth/binding.json" "$root/dr-auth/binding.json"
touch "$root/export-auth/rotation.lock"
chmod 600 "$root/export-auth/rotation.lock"
touch "$root/dr-auth/rotation.lock"
cat > "$root/export-auth/seal" <<'SH'
#!/bin/bash
set -euo pipefail
dir=${0%/*}
test "\"$1\"" = "$(cat "$dir/seal-version.json")"
printf '%s\n' "$1"
exec /usr/bin/openssl cms -encrypt -aes-256-gcm -binary -outform DER "$dir/$1.crt"
SH
cat > "$root/key-service/open" <<'SH'
#!/bin/bash
set -euo pipefail
dir=$(dirname "$(readlink -f "$0")")
test "$1" = "$(cat "$dir/approved")" || test "$1" = "$(cat "$dir/alternate")"
/usr/bin/perl -MJSON::PP -e '
    my ($file, $version, $generation, $digest, $source, $format) = @ARGV;
    open my $f, "<", $file or die;
    local $/;
    my $grant = decode_json(<$f>);
    exit !($grant->{key_version} eq $version && $grant->{generation} eq $generation
        && $grant->{ordinary_sha256} eq $digest && $grant->{source} eq $source
        && $grant->{format} eq $format);
' "$dir/grant.json" "$@"
fault=$(cat "$dir/fault")
if [ "$fault" = receipt ]; then
    cat "$dir/alternate"
else
    printf '%s\n' "$1"
fi
/usr/bin/openssl cms -decrypt -binary -inform DER -inkey "$dir/$1.pem" |
/usr/bin/perl -MJSON::PP -0777 -e '
    my $mode = shift;
    local $/;
    my $input = <STDIN>;
    if ($mode eq "" || $mode eq "receipt") { print $input; exit; }
    my $p = decode_json($input);
    my $key = $p->{api_keys}[0];
    if ($mode eq "extra") { $key->{raw_key} = "synthetic-raw-key"; }
    elsif ($mode eq "type") { $key->{pepper_epoch} = "0"; }
    elsif ($mode eq "required") { delete $key->{revoked_at}; }
    elsif ($mode eq "singleton") { delete $p->{credential_pepper_state}; }
    elsif ($mode eq "future") { $key->{pepper_epoch} = 1; }
    elsif ($mode eq "count") { pop @{$p->{api_keys}}; }
    elsif ($mode eq "binding") { $key->{tenant_security_epoch} = undef; }
    else { die "unknown fixture fault"; }
    print encode_json($p);
' "$fault"
SH
printf '%s\n' "$version" > "$root/key-service/approved"
printf '%s\n' "$other" > "$root/key-service/alternate"
touch "$root/key-service/fault"
chmod 600 "$root/key-service/"*.pem
chmod 644 "$root/key-service/"{approved,alternate,fault}
chmod 700 "$root/export-auth/seal"
chmod 755 "$root/key-service/open"
chown nobody "$root/key-service/"*.pem
ln -s "$root/key-service/open" "$root/dr-auth/open"
chown -R postgres "$root/export-auth"
chown -R nobody "$root/dr-auth"
seal() {
    runuser -u postgres -- /maintenance backup export --socket "$PGHOST" --database "$PGDATABASE" \
        --output-root "$root/output" --restricted-authority "$root/export-auth"
}
verify() {
    runuser -u nobody -- /maintenance backup verify-restricted --candidate "$candidate" --restricted-authority "$root/dr-auth"
}
refuse() {
    local message=$1; shift
    if "$@" > "$root/refusal" 2>&1; then
        echo "expected refusal: $message" >&2; exit 1
    fi
    grep -Fq "$message" "$root/refusal" || { cat "$root/refusal" >&2; exit 1; }
    printf 'rejected: %s\n' "$message"
}
refuse 'credential import requires an isolated scratch database' \
    psql -v ON_ERROR_STOP=1 -c "SELECT control.import_scratch_credential_projection(0, '[]')"
refuse 'permission denied for function import_scratch_credential_projection' \
    psql -v ON_ERROR_STOP=1 -c "SET ROLE role_gateway; SELECT control.import_scratch_credential_projection(0, '[]')"
refuse 'permission denied for function import_scratch_credential_projection' \
    psql -v ON_ERROR_STOP=1 -c "SET ROLE role_maintenance; SELECT control.import_scratch_credential_projection(0, '[]')"
mkdir -m 755 "$root/bin"
real_dump=$(command -v pg_dump)
cat > "$root/bin/pg_dump" <<SH
#!/bin/bash
set -e
case " \$* " in
    *" --snapshot="*)
        if flock -xn "$root/export-auth/rotation.lock" true; then
            echo 'source rotation acquired its fence during capture' >&2; exit 90
        fi
        if psql -v ON_ERROR_STOP=1 -v VERBOSITY=verbose \
            -c 'BEGIN; LOCK TABLE control.credential_pepper_state IN ROW EXCLUSIVE MODE NOWAIT; ROLLBACK;' \
            > "$root/source/sql-lock-probe" 2>&1; then
            echo 'source SQL rotation lock was acquired during capture' >&2; exit 91
        fi
        grep -Fq '55P03' "$root/source/sql-lock-probe"
        PGOPTIONS='-c lock_timeout=5s' psql -v ON_ERROR_STOP=1 -c "UPDATE control.api_keys SET status='REVOKED' WHERE prefix='synthetic-a-verifier-witness'" >&2
        ;;
esac
exec "$real_dump" "\$@"
SH
chmod 755 "$root/bin/pg_dump"
PATH="$root/bin:$PATH" seal > "$root/result"
grep -q 'RESTRICTED_SEALED' "$root/result"
grep -Fq '55P03' "$root/source/sql-lock-probe"
printf 'source SQL rotation contention: 55P03\n'
generation=$(basename "$(find "$root/output" -mindepth 1 -maxdepth 1 -type d)" -candidate)
original="$root/output/$generation-candidate"
staged="/r82-admin/stage/$generation-candidate"
candidate="/r82-read/stage/$generation-candidate"
file="$staged/restricted/credentials.enc"
test "$(stat -c '%a' "$original/restricted")" = 700
test "$(stat -c '%a' "$original/restricted/credentials.enc")" = 600
test -z "$(grep -RalE "verifier-witness|(af){32}|$pepper" "$original" "$root/result")"
test "$(psql -Atc "SELECT status FROM control.api_keys WHERE prefix='synthetic-a-verifier-witness'")" = REVOKED
test ! -e "$root/output/current"
test -z "$(find "$root/output" -name VERIFIED)"
cp -a "$original" "$staged"
chown -R nobody "$staged"
mkdir "$root/output/previous"
printf 'synthetic-previous\n' > "$root/output/previous/VERIFIED"
ln -s previous "$root/output/current"
grant() {
    local expected_version=$1 target_generation=${2:-$generation}
    local digest
    digest=$(perl -MJSON::PP -0777 -ne '
        my $m = decode_json($_); delete $m->{restricted};
        print JSON::PP->new->canonical->encode($m);
    ' "$staged/manifest.json" | sha256sum)
    request=("$expected_version" "$target_generation" "${digest%% *}" "$source" "humaux-restricted-credentials/1")
    printf '{"format":"humaux-restricted-credentials/1","source":"%s","generation":"%s","ordinary_sha256":"%s","key_version":"%s"}' \
        "$source" "$target_generation" "${digest%% *}" "$expected_version" > "$root/dr-auth/grant.json"
    chown nobody "$root/dr-auth/grant.json"
    install -m 644 "$root/dr-auth/grant.json" "$root/key-service/grant.json"
}
descriptor() {
    perl -MJSON::PP -0777 -i -pe '
        my $m = decode_json($_);
        $m->{restricted}{bytes} = 0 + $ENV{TEST_ENVELOPE_BYTES};
        $m->{restricted}{sha256} = $ENV{TEST_ENVELOPE_HASH};
        $_ = JSON::PP->new->canonical->encode($m);
    ' "$staged/manifest.json"
    chown nobody "$staged/manifest.json"
}
refresh_descriptor() {
    local checksum
    checksum=$(sha256sum "$file")
    TEST_ENVELOPE_BYTES=$(stat -c '%s' "$file") TEST_ENVELOPE_HASH=${checksum%% *} descriptor
}
grant "$version"
test "$(runuser -u nobody -- find /r82-read/stage -mindepth 1 -maxdepth 1 -type d)" = "$candidate"
chmod 755 "$root/output" "$original"
runuser -u daemon -- test -x "$original"
if runuser -u daemon -- test -x "$original/restricted" || runuser -u daemon -- test -r "$original/restricted"; then
    echo 'C7 can access the restricted directory' >&2; exit 1
fi
chmod 700 "$root/output" "$original"
cp "$file" "$root/ciphertext-copy"
chmod 644 "$root/ciphertext-copy"
decrypt_copy() {
    runuser -u "$1" -- bash -c 'copy=$1; shift; exec "$@" < "$copy"' bash \
        "$root/ciphertext-copy" "$root/key-service/open" "${request[@]}"
}
decrypt_copy nobody >/dev/null
for identity in postgres daemon; do
    runuser -u "$identity" -- test -r "$root/ciphertext-copy"
    if decrypt_copy "$identity" >/dev/null 2>&1; then
        echo "$identity unexpectedly decrypted the authorized ciphertext copy" >&2; exit 1
    fi
done
refuse 'Read-only file system' runuser -u nobody -- bash -c 'exec 3>>"$1"' bash "$candidate/restricted/credentials.enc"
if runuser -u nobody -- test -x /r82-admin; then
    echo 'DR can traverse the writable handoff alias' >&2; exit 1
fi
printf 'permissions: one valid request, DR opens the copy, exporter and C7 refuse, selected handoff is read-only\n'
chmod 644 "$file"
refuse 'restricted input must be a private regular file' verify
chmod 600 "$file"
mv "$file" "$file.real"
ln -s credentials.enc.real "$file"
refuse 'cannot securely open restricted input' verify
unlink "$file"
mv "$file.real" "$file"
printf x >> "$file"
refuse 'restricted envelope descriptor differs' verify
cp "$root/ciphertext-copy" "$file"
perl -0777 -i -pe 'substr($_, int(length($_)/2), 1) ^= "\x01";' "$file"
chown nobody "$file"
refresh_descriptor
refuse 'restricted key provider refused' verify
cp "$root/ciphertext-copy" "$file"
seal > "$root/substitute-result"
substitute=$(find "$root/output" -name credentials.enc ! -path "$original/*")
cp "$substitute" "$file"
refresh_descriptor
refuse 'restricted context or table counts differ' verify
cp "$root/ciphertext-copy" "$file"
cp "$original/manifest.json" "$staged/manifest.json"
rm "$root/dr-auth/grant.json"
refuse 'cannot securely open restricted input' verify
grant 00000000-0000-0000-0000-000000000000
refuse 'independent restricted key grant does not match' verify
grant "$version" "$other"
refuse 'independent restricted key grant does not match' verify
grant "$other"
refuse 'restricted key provider refused' verify
grant aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa
refuse 'restricted key provider refused' verify
grant "$version"
printf '"%s"' "$other" > "$root/export-auth/seal-version.json"
seal > "$root/second-version-result"
printf '"%s"' "$version" > "$root/export-auth/seal-version.json"
mkdir -m 700 "$root/staging-vault"
mv "$staged" "$root/staging-vault/first"
(
    next=$(perl -MJSON::PP -0777 -ne 'print decode_json($_)->{candidate}' "$root/second-version-result")
    generation=$(basename "$next" -candidate)
    staged="/r82-admin/stage/$generation-candidate"
    candidate="/r82-read/stage/$generation-candidate"
    cp -a "$next" "$staged"
    chown -R nobody "$staged"
    test "$(runuser -u nobody -- find /r82-read/stage -mindepth 1 -maxdepth 1 -type d)" = "$candidate"
    grant "$other"
    verify | grep -q 'RESTRICTED_SCRATCH_CHECKED'
    mv "$staged" "$root/staging-vault/second"
)
mv "$root/staging-vault/first" "$staged"
grant "$version"
printf receipt > "$root/key-service/fault"
decrypt_copy nobody >/dev/null
refuse 'restricted key provider version mismatch' verify
: > "$root/key-service/fault"
for fault in extra type required singleton future count; do
    printf '%s' "$fault" > "$root/key-service/fault"
    case "$fault" in
        future) refuse 'restricted projection contains invalid pepper metadata or verifier' verify ;;
        count) refuse 'restricted context or table counts differ' verify ;;
        *) refuse 'invalid restricted projection field or type' verify ;;
    esac
done
: > "$root/key-service/fault"
real_restore=$(command -v pg_restore)
cat > "$root/bin/pg_restore" <<SH
#!/bin/bash
set -e
"$real_restore" "\$@"
case " \$* " in
    *" --data-only "*)
        mode=\$(cat "$root/probe-mode")
        rehash=false
        if [ "\$mode" = window ]; then rehash=true; fi
        psql -v ON_ERROR_STOP=1 -c "INSERT INTO control.credential_pepper_state(id,epoch,rehash_open) VALUES(true,17,\$rehash)"
        ;;
esac
SH
chmod 755 "$root/bin/pg_restore"
cat > "$root/bin/pg_ctl" <<'SH'
#!/bin/bash
set -euo pipefail
root=${0%/bin/*}
if [ "${!#}" = stop ]; then
    mode=$(cat "$root/probe-mode")
    export PGHOST=${2%/data} PGUSER=postgres PGDATABASE=humaux_thread_ci_candidate
    if grep -aqE 'verifier-witness|(af){32}' "$PGHOST/postgres.log"; then
        touch "$root/handoff/sensitive-log"
    fi
    psql -Atq -v ON_ERROR_STOP=1 -c "
        SELECT epoch, rehash_open FROM control.credential_pepper_state ORDER BY id;
        SELECT count(*) FROM control.api_keys;
        SELECT tenant_id, name, security_epoch FROM control.tenants WHERE name = 'synthetic-b';
    " > "$root/handoff/$mode-readback"
fi
exec /usr/lib/postgresql/19/bin/pg_ctl "$@"
SH
chmod 755 "$root/bin/pg_ctl"
touch "$root/probe-mode"
chmod 644 "$root/probe-mode"
unaffected=$(psql -Atq -v ON_ERROR_STOP=1 -c "SELECT tenant_id, name, security_epoch FROM control.tenants WHERE name='synthetic-b'")
test -n "$unaffected"
assert_scratch_unchanged() {
    local mode=$1 window=$2
    if ! cmp -s <(printf '17|%s\n0\n%s\n' "$window" "$unaffected") "$root/handoff/$mode-readback"; then
        echo "scratch $mode refusal changed singleton, verifiers or other-tenant witness" >&2; exit 1
    fi
    printf 'scratch %s refusal preserved singleton, no verifiers and exact other-tenant witness\n' "$mode"
}
printf binding > "$root/probe-mode"
printf binding > "$root/key-service/fault"
PATH="$root/bin:$PATH" refuse 'restricted rows failed scratch import or violated pinned binding constraints' verify
assert_scratch_unchanged binding f
if [ -e "$root/handoff/sensitive-log" ]; then
    echo 'scratch constraint diagnostic leaked a synthetic verifier witness' >&2
    exit 1
fi
: > "$root/key-service/fault"
printf window > "$root/probe-mode"
PATH="$root/bin:$PATH" refuse 'target DB pepper window is open' verify
assert_scratch_unchanged window t
rm "$root/bin/pg_restore"
rm "$root/bin/pg_ctl"
for binding in missing higher lower version previous rotating; do
    case "$binding" in
        missing) rm "$root/dr-auth/binding.json" ;;
        higher) sed -i 's/"epoch":0/"epoch":1/' "$root/dr-auth/binding.json" ;;
        lower) sed -i 's/"epoch":0/"epoch":-1/' "$root/dr-auth/binding.json" ;;
        version) sed -i "s/$pepper/$other/" "$root/dr-auth/binding.json" ;;
        previous) sed -i 's/"previous_pepper":false/"previous_pepper":true/' "$root/dr-auth/binding.json" ;;
        rotating) sed -i 's/"rotating":false/"rotating":true/' "$root/dr-auth/binding.json" ;;
    esac
    if [ "$binding" = missing ]; then
        refuse 'cannot securely open restricted input' verify
    else
        refuse 'credential deployment binding mismatch or rotation active' verify
    fi
    cp "$root/export-auth/binding.json" "$root/dr-auth/binding.json"
    chown nobody "$root/dr-auth/binding.json"
done
cat > "$root/bin/pg_ctl" <<'SH'
#!/bin/bash
set -e
bin=${0%/*}
if [ "${!#}" = stop ]; then
    PGHOST=${2%/data} PGUSER=postgres PGDATABASE=humaux_thread_ci_candidate \
        psql -Atq -v ON_ERROR_STOP=1 -c "SELECT 1 / ((count(*) = 2) AND (count(DISTINCT tenant_id) = 2) AND bool_and(status='ACTIVE' AND last_used_at IS NULL AND pepper_epoch=0 AND key_hash=decode(repeat('af',32),'hex')))::int FROM control.api_keys" > "${bin%/*}/handoff/witness"
fi
exec /usr/lib/postgresql/19/bin/pg_ctl "$@"
SH
chmod 755 "$root/bin/pg_ctl"
PATH="$root/bin:$PATH" verify > "$root/verified"
grep -q 'RESTRICTED_SCRATCH_CHECKED' "$root/verified"
test "$(cat "$root/handoff/witness")" = 1
printf 'scratch: two tenants, snapshot verifier bytes and status preserved, last_used_at omitted\n'
rm "$root/bin/pg_ctl"
mapfile -t data_tables < <(awk -F'"' '
    /^\["/ { table = $2 }
    /^class = "KNOWLEDGE"/ { print "--table-and-children=" table }
' "$original/catalog.toml")
test "$(psql -Atc 'SELECT count(*) FROM control.sessions')" = 0
mv "$staged/dump" "$root/clean-dump"
"$real_dump" --format=directory --compress=zstd:3 --data-only --no-large-objects --strict-names \
    "${data_tables[@]}" --table=control.sessions --file "$staged/dump"
"$real_restore" --list "$staged/dump" | grep -F 'TABLE DATA control sessions' > /dev/null
R82_DUMP="$staged/dump" perl -MJSON::PP -MDigest::SHA -0777 -i -pe '
    my $m = decode_json($_);
    my $dir = $ENV{R82_DUMP};
    opendir my $d, $dir or die;
    my @files = sort grep { !/^\./ } readdir $d;
    $m->{files} = [map {
        open my $f, "<:raw", "$dir/$_" or die;
        { path => "dump/$_", bytes => -s $f,
          sha256 => Digest::SHA->new(256)->addfile($f)->hexdigest };
    } @files];
    $_ = JSON::PP->new->canonical->encode($m);
' "$staged/manifest.json"
chown -R nobody "$staged/dump" "$staged/manifest.json"
grant "$version"
decrypt_copy nobody | tail -n +2 | perl -MJSON::PP -0777 -e '
    my $digest = shift;
    local $/;
    my $projection = decode_json(<STDIN>);
    $projection->{context}{ordinary_sha256} = $digest;
    print encode_json($projection);
' "${request[2]}" | runuser -u postgres -- "$root/export-auth/seal" "${request[@]}" | tail -n +2 > "$file"
refresh_descriptor
refuse 'dump TOC differs from catalog data relations' verify
printf 'DR-side authenticated archive: forbidden empty relation rejected by TOC\n'
mv "$staged/dump" "$root/forbidden-dump"
mv "$root/clean-dump" "$staged/dump"
cp "$root/ciphertext-copy" "$file"
cp "$original/manifest.json" "$staged/manifest.json"
grant "$version"
verify | grep -q '"identity_cutover":"HOLD"'
cp -a "$root/dr-auth" "$root/cutover-auth"
cp -a "$root/key-service" "$root/cutover-key-service"
ln -sfn "$root/cutover-key-service/open" "$root/cutover-auth/open"
chown -R postgres "$root/cutover-auth" "$root/cutover-key-service"
psql -v ON_ERROR_STOP=1 <<'SQL'
UPDATE control.user_emails SET original_email='cli-new@example.invalid', canonical_email='cli-new@example.invalid'
WHERE canonical_email='cli-old@example.invalid';
UPDATE control.workspace_memberships SET state='REMOVED'
WHERE workspace_id='aaaaaaaa-2000-4000-8000-000000000001';
SQL
verify_cutover() {
    runuser -u postgres -- /maintenance backup verify-restricted \
        --candidate "$original" --restricted-authority "$root/cutover-auth" \
        --identity-source-socket "$PGHOST" --identity-source-database "$PGDATABASE"
}
cat > "$root/bin/identity-state" <<'SH'
#!/bin/bash
exec psql -XAt -v ON_ERROR_STOP=1 -c '
    SELECT jsonb_build_array(
        (SELECT jsonb_agg(h ORDER BY singleton) FROM control.dr_identity_head h),
        (SELECT jsonb_agg(e ORDER BY user_email_id) FROM control.user_emails e),
        (SELECT jsonb_agg(w ORDER BY tenant_id, workspace_id, user_id) FROM control.workspace_memberships w));'
SH
cat > "$root/bin/pg_ctl" <<'SH'
#!/bin/bash
set -euo pipefail
root=${0%/bin/*}
if [ "${!#}" = stop ]; then
    export PGHOST=${2%/data} PGUSER=postgres PGDATABASE=humaux_thread_ci_candidate
    if [ -f "$root/handoff/identity-before" ]; then
        "$root/bin/identity-state" > "$root/handoff/identity-after"
    else
        psql -XAt -v ON_ERROR_STOP=1 -c "
            SELECT canonical_email FROM control.user_emails ORDER BY canonical_email;
            SELECT unreconciled_users FROM control.dr_identity_head WHERE singleton;
            SELECT state FROM control.workspace_memberships WHERE workspace_id='aaaaaaaa-2000-4000-8000-000000000001';
        " > "$root/handoff/identity-reconciled"
    fi
fi
exec /usr/lib/postgresql/19/bin/pg_ctl "$@"
SH
chmod 755 "$root/bin/identity-state" "$root/bin/pg_ctl"
chown postgres "$root/handoff"
PATH="$root/bin:$PATH" verify_cutover > "$root/cutover"
grep -q '"identity_cutover":"SCRATCH_RECONCILED"' "$root/cutover"
cmp <(printf '%s\n' 'cli-new@example.invalid' '{bbbbbbbb-0000-4000-8000-000000000002}' 'REMOVED') \
    "$root/handoff/identity-reconciled"
cat > "$root/bin/pg_restore" <<'SH'
#!/bin/bash
set -euo pipefail
/usr/lib/postgresql/19/bin/pg_restore "$@"
case " $* " in
    *" --data-only "*)
        root=${0%/bin/*}
        psql -Xq -v ON_ERROR_STOP=1 -c "ALTER TABLE control.workspace_memberships ADD CONSTRAINT fixture_workspace_stays_active
            CHECK (workspace_id <> 'aaaaaaaa-2000-4000-8000-000000000001' OR state = 'ACTIVE')"
        "$root/bin/identity-state" > "$root/handoff/identity-before"
        ;;
esac
SH
chmod 755 "$root/bin/pg_restore"
PATH="$root/bin:$PATH" refuse 'scratch identity reconciliation refused' verify_cutover
test -s "$root/handoff/identity-before"
cmp "$root/handoff/identity-before" "$root/handoff/identity-after"
rm "$root/bin/pg_restore" "$root/bin/pg_ctl"
mkdir -m 755 "$root/drift" "$root/toc"
cat > "$root/drift/pg_dump" <<SH
#!/bin/bash
set -e
sed -i "s/$pepper/$other/" "$root/export-auth/binding.json"
exec "$real_dump" "\$@"
SH
chmod 755 "$root/drift/pg_dump"
PATH="$root/drift:$PATH" refuse 'source rotation binding changed during capture' seal
sed -i "s/$other/$pepper/" "$root/export-auth/binding.json"
cat > "$root/toc/pg_dump" <<SH
#!/bin/bash
set -e
exec "$real_dump" "\$@" "--table=\$(cat "$root/toc/credential-table")"
SH
chmod 755 "$root/toc/pg_dump"
touch "$root/toc/credential-table"
chmod 644 "$root/toc/credential-table"
for table in api_keys credential_pepper_state email_challenges email_change_requests oauth_authorization_codes \
    oauth_client_registrations oauth_grants oauth_refresh_tokens password_credentials password_reset_challenges \
    recovery_codes sessions team_invitations; do
    printf 'control.%s' "$table" > "$root/toc/credential-table"
    PATH="$root/toc:$PATH" refuse 'dump TOC differs from catalog data relations' seal
    printf 'excluded TOC relation: control.%s\n' "$table"
done
psql -v ON_ERROR_STOP=1 -c 'UPDATE control.credential_pepper_state SET rehash_open=true WHERE id'
refuse 'source pepper window is open' seal
test "$(readlink "$root/output/current")" = previous
test "$(cat "$root/output/current/VERIFIED")" = synthetic-previous
test "$(find "$root/output" -name VERIFIED)" = "$root/output/previous/VERIFIED"
printf 'publication: old current pointer and marker preserved\n'

refuse 'ERASURE_REPLAY_REQUIRES_SCRATCH' psql -Xqv ON_ERROR_STOP=1 -c \
    "SELECT control.stage_scratch_erasure_checkpoint(NULL, NULL, NULL, NULL, NULL, NULL, ARRAY[]::uuid[])"
psql -Xqv ON_ERROR_STOP=1 <<'SQL'
UPDATE control.credential_pepper_state SET rehash_open=false WHERE id;
UPDATE control.tenants SET state='ACTIVE' WHERE name='synthetic-a';
INSERT INTO control.api_keys(api_key_id, tenant_id, prefix, key_hash, status, scopes,
    authorization_version, user_id, workspace_id, tenant_security_epoch, user_security_epoch)
SELECT 'aaaaaaaa-3000-4000-8000-000000000001', t.tenant_id, 'synthetic-publisher',
    decode(repeat('cd',32),'hex'), 'ACTIVE', ARRAY['memory:write'], 1,
    u.user_id, 'aaaaaaaa-2000-4000-8000-000000000001', t.security_epoch, u.security_epoch
FROM control.tenants t CROSS JOIN control.users u
WHERE t.name='synthetic-a' AND u.user_id='aaaaaaaa-0000-4000-8000-000000000001';
UPDATE control.workspace_memberships SET state='ACTIVE'
WHERE workspace_id='aaaaaaaa-2000-4000-8000-000000000001';
INSERT INTO control.private_reasoning_domains(reasoning_domain_id,tenant_id,name)
SELECT 'aaaaaaaa-4500-4000-8000-000000000001',tenant_id,'publication'
FROM control.tenants WHERE name='synthetic-a';
WITH evidence AS (
    INSERT INTO private.evidence_objects(evidence_id, tenant_id, evidence_kind, payload_sha256,
        data_class, origin_class, visibility_class, visibility_user_id, reasoning_domain_id)
    SELECT 'aaaaaaaa-4000-4000-8000-000000000001', tenant_id, 'EVENT', decode(repeat('ef',32),'hex'),
        'INTERNAL', 'DirectUserInput', 'USER_PRIVATE', 'aaaaaaaa-0000-4000-8000-000000000001',
        'aaaaaaaa-4500-4000-8000-000000000001'
    FROM control.tenants WHERE name='synthetic-a'
    RETURNING evidence_id
), memories AS (
    INSERT INTO private.memory_records(memory_id, tenant_id, memory_type, content,
        visibility_class, visibility_workspace_id, authority_class, confidence, status, asserted_at, epistemic_status)
    SELECT 'aaaaaaaa-5000-4000-8000-000000000001', tenant_id, 'NOTE', '{"title":"erase after export"}',
        'WORKSPACE_SHARED', 'aaaaaaaa-2000-4000-8000-000000000001',
        'ProjectConstraint', 0.9, 'active', clock_timestamp(), 'SOURCE_REPORTED'
    FROM control.tenants WHERE name='synthetic-a'
    RETURNING memory_id
)
INSERT INTO private.memory_evidence(memory_id,evidence_id,role,grounding_mode)
SELECT memory_id,evidence_id,'PRIMARY','SNAPSHOT' FROM memories CROSS JOIN evidence;
SQL
mkdir -m 700 "$root/publication"
chown postgres "$root/publication"
mkdir -m 700 "$root/retirement-registry" "$root/registry" "$root/signer" "$root/authorities" "$root/sources"
mkdir -m 700 "$root/sources/retained" "$root/sources/pgbackrest" "$root/sources/wal" "$root/sources/cursors"
chown -R postgres "$root/retirement-registry" "$root/registry" "$root/authorities" "$root/sources"
for issuer in m19 cutover backup unrelated; do
    openssl req -x509 -newkey rsa:2048 -noenc -days 1 -subj "/CN=$issuer" \
        -out "$root/$issuer.crt" -keyout "$root/signer/$issuer.key" >/dev/null 2>&1
    chmod 644 "$root/$issuer.crt"
done
epoch=0
deployment=aaaaaaaa-1000-4000-8000-000000000001
sign_recovery() {
    local issuer=$1 input=$2 output=$3
    openssl cms -sign -binary -nodetach -in "$input" -outform DER \
        -signer "$root/$issuer.crt" -inkey "$root/signer/$issuer.key" -out "$root/signer/sealed"
    install -o postgres -m 600 "$root/signer/sealed" "$output"
    sync "$output"
}
recovery_epoch() {
    local archive=${1:-no} archive_digest="" cutover_digest
    local exports=${2:-"$root/publication"} registry_root=${3:-"$root/registry"}
    epoch=$((epoch+1))
    registry="$registry_root/$epoch"
    install -o postgres -m 700 -d "$registry"
    psql -XAtqv ON_ERROR_STOP=1 -c "
        SELECT jsonb_build_object(
            'head',jsonb_build_array(h.generation,h.record_no,ARRAY(
                SELECT get_byte(h.record_sha256,n) FROM generate_series(0,31) n)),
            'head_hex',h.record_sha256,
            'confirmations',COALESCE((SELECT jsonb_agg(deletion_request_id ORDER BY deletion_request_id)
                FROM control.deletion_requests WHERE logical_deleted_at IS NOT NULL),'[]'::jsonb),
            'records',COALESCE((SELECT jsonb_agg(j ORDER BY record_no) FROM control.erasure_journal_v2 j),'[]'::jsonb),
            'ledger',COALESCE((SELECT jsonb_agg(l ORDER BY request_id) FROM control.erasure_ledger l),'[]'::jsonb)
        ) FROM control.erasure_journal_v2_head h" > "$root/signer/source"
    perl -MJSON::PP -0777 -e '
        my ($deployment,$epoch)=splice @ARGV,0,2; my $s=decode_json(<>);
        print encode_json({format=>"humaux-erasure-cutover/1",deployment=>$deployment,epoch=>0+$epoch,
            head=>$s->{head},confirmations=>$s->{confirmations}});
    ' "$deployment" "$epoch" "$root/signer/source" > "$root/signer/cutover"
    sign_recovery cutover "$root/signer/cutover" "$registry/cutover.cms"
    cutover_digest=$(sha256sum "$registry/cutover.cms" | cut -d' ' -f1)
    if [ "$archive" = yes ]; then
        perl -MJSON::PP -0777 -e '
            my ($deployment)=splice @ARGV,0,1; my $s=decode_json(<>);
            print encode_json({format=>"humaux-erasure-segment/1",deployment=>$deployment,generation=>$s->{head}[0],
                records=>$s->{records},ledger=>$s->{ledger}});
        ' "$deployment" "$root/signer/source" > "$root/signer/archive"
        sign_recovery cutover "$root/signer/archive" "$root/signer/durable-archive.cms"
    fi
    if [ "$archive" != no ]; then
        install -o postgres -m 600 "$root/signer/durable-archive.cms" "$registry/archive.cms"
        sync "$registry/archive.cms"
        archive_digest=$(sha256sum "$registry/archive.cms" | cut -d' ' -f1)
        perl -MJSON::PP -0777 -e '
            my ($deployment,$epoch,$digest,$cutover)=splice @ARGV,0,4; my $s=decode_json(<>);
            print encode_json({format=>"humaux-erasure-archive/1",deployment=>$deployment,epoch=>0+$epoch,
                digest=>$digest,cutover_sha256=>$cutover,generation=>$s->{generation},
                through=>scalar @{$s->{records}},head=>$s->{records}[-1]{record_sha256}});
        ' "$deployment" "$epoch" "$archive_digest" "$cutover_digest" "$root/signer/archive" > "$root/signer/checkpoint"
        sign_recovery backup "$root/signer/checkpoint" "$registry/checkpoint.cms"
    fi
    perl -MJSON::PP -MDigest::SHA -e '
        my ($exports,$deployment,$epoch,$archive,$cutover)=@ARGV;
        my $sources={exports=>{},retained=>{},pgbackrest=>{},wal=>{}};
        my @artifacts;
        for my $candidate (glob("$exports/*-candidate")) {
            my ($id)=$candidate=~m{/([^/]+)-candidate$};
            open my $f,"<","$candidate/manifest.json" or die $!;
            local $/; my $json=<$f>; my $digest=Digest::SHA::sha256_hex($json);
            $sources->{exports}{$id}=$digest;
            push @artifacts,{id=>$id,digest=>$digest,backup=>decode_json($json)->{erasure_checkpoint},
                disposition=>"supported"};
        }
        my $active=readlink "$exports/current";
        $active=~s/-candidate$// if defined $active;
        print encode_json({format=>"humaux-recovery-inventory/1",deployment=>$deployment,epoch=>0+$epoch,
            archive_digest=>$archive||undef,cutover_sha256=>$cutover,
            active=>$active,artifacts=>\@artifacts,sources=>$sources,
            source_cursors=>{map { $_ => 0+$epoch } keys %$sources}});
    ' "$exports" "$deployment" "$epoch" "$archive_digest" "$cutover_digest" > "$root/signer/inventory"
    sign_recovery backup "$root/signer/inventory" "$registry/inventory.cms"
    sync -f "$registry"
    (
        flock -x 8
        flock -x 9
        for producer in exports retained pgbackrest wal; do
            printf '%s\n' "$epoch" > "$root/sources/cursors/$producer"
            chown postgres "$root/sources/cursors/$producer"
        done
        printf '%s\n' "$epoch" > "$registry_root/.epoch"
        chown postgres "$registry_root/.epoch"
        mv "$registry_root/.epoch" "$registry_root/epoch"
        sync -f "$registry_root"
    ) 8<"$root/sources" 9<"$registry_root"
}
capture_publication() {
    if ! runuser -u postgres -- /maintenance backup export --socket "$PGHOST" --database "$PGDATABASE" \
        --output-root "$root/publication" --restricted-authority "$root/export-auth" --scratch-publication \
        > "$root/publication-receipt"; then
        cat "$root/publication-receipt" >&2
        return 1
    fi
    selected=$(perl -MJSON::PP -0777 -ne 'print decode_json($_)->{candidate}' "$root/publication-receipt")
    pin=$(perl -MJSON::PP -0777 -ne 'print decode_json($_)->{manifest_sha256}' "$root/publication-receipt")
    grant_publication "$selected"
}
grant_publication() {
    local staged=$1
    grant "$version" "$(basename "$staged" -candidate)"
    install -o postgres -m 600 "$root/dr-auth/grant.json" "$root/cutover-auth/grant.json"
    install -o postgres -m 644 "$root/key-service/grant.json" "$root/cutover-key-service/grant.json"
}
handoff() {
    runuser -u postgres -- /maintenance "$@" --output-root "$root/publication" \
        --restricted-authority "$root/cutover-auth" \
        --identity-source-socket "$PGHOST" --identity-source-database "$PGDATABASE" \
        --recovery-registry "$root/registry" --recovery-epoch "$epoch" \
        --recovery-deployment "$deployment" \
        --inventory-signer "$root/backup.crt" --cutover-signer "$root/cutover.crt"
}
publish() {
    handoff backup publish --candidate "$selected" --manifest-pin "$pin"
}
require_output() {
    local expected=$1 output
    shift
    if ! output=$("$@") || ! grep -Fq "$expected" <<< "$output"; then
        printf 'expected %s from %s\n%s\n' "$expected" "$1" "$output" >&2
        return 1
    fi
}

(
    umask 022
    dr_failures=0
    dr_assert() {
        local name=$1
        shift
        if "$@"; then
            printf 'DR-02 PASS %s\n' "$name"
        else
            printf 'DR-02 FAIL %s\n' "$name" >&2
            dr_failures=$((dr_failures+1))
        fi
    }
    dr_clock() {
        printf '%s\n' "$1" > "$scenario/clock.next"
        mv "$scenario/clock.next" "$scenario/clock"
    }
    dr_inspect() {
        local name=$1 mounts=$2
        local project="humaux-dr02-$name"
        cat > "$scenario/compose.json" <<JSON
{"name":"$project","services":{"dr-serve":{"image":"humaux-maintenance:fixture","user":"999:999",
 "mem_limit":1048576,"memswap_limit":1048576,"cpus":1,"pids_limit":32}}}
JSON
        cat > "$scenario/running.json" <<JSON
{"project":"$project","release":"synthetic-dr02-fixture","observed_at":88200,"containers":[{
 "RestartCount":0,"State":{"Status":"running","Health":{"Status":"healthy"}},
 "Config":{"User":"999:999","Env":[],"Labels":{"com.docker.compose.service":"dr-serve","com.docker.compose.project":"$project"}},
 "HostConfig":{"PortBindings":null,"Memory":1048576,"MemorySwap":1048576,"NanoCpus":1000000000,"PidsLimit":32,
 "ReadonlyRootfs":true,"Privileged":false,"CapDrop":["ALL"],"CapAdd":null,"Binds":null,
 "SecurityOpt":["no-new-privileges:true"],"RestartPolicy":{"Name":"unless-stopped"}},"Mounts":$mounts}]}
JSON
    }
    dr_prepare() {
        scenario="$root/dr02-$1"
        mkdir -m 755 "$scenario"
        install -o postgres -m 700 -d "$scenario/export" "$scenario/registry"
        install -m 755 -d "$scenario/approvals"
        cat > "$scenario/config.json" <<JSON
{"socket":"$PGHOST","database":"$PGDATABASE","output_root":"$scenario/export",
 "export_authority":"$root/export-auth","publish_authority":"$root/cutover-auth",
 "approvals":"$scenario/approvals","recovery_registry":"$scenario/registry",
 "recovery_deployment":"$deployment","inventory_signer":"$root/backup.crt","cutover_signer":"$root/cutover.crt",
 "project":"humaux-dr02-$1","release":"synthetic-dr02-fixture",
 "compose_json":"$scenario/compose.json","running_evidence":"$scenario/running.json"}
JSON
        dr_clock "$2"
    }
    dr_start() {
        setpriv --reuid=postgres --regid=postgres --init-groups /maintenance dr serve \
            --config "$scenario/config.json" --scratch-clock "$scenario/clock" > "$scenario/$1" 2>&1 &
        dr_pid=$!
    }
    dr_wait() {
        local pid=$1 log=$2 pattern=$3
        local end=$((SECONDS+180))
        until grep -Eq "$pattern" "$log"; do
            if ! kill -0 "$pid" 2>/dev/null || (( SECONDS >= end )); then
                cat "$log" >&2
                printf 'DR-02 timed out waiting for %s\n' "$pattern" >&2
                return 1
            fi
            sleep 0.1
        done
    }
    dr_prepare schedule 88199
    dr_inspect schedule '[]'
    dr_start first
    dr_wait "$dr_pid" "$scenario/first" '"stage":"tick","unix_seconds":88199'
    dr_assert schedule_before_0030_no_export test ! -e "$scenario/export/.dr-serve/state.json"
    dr_clock 88200
    dr_wait "$dr_pid" "$scenario/first" '"exit":0,"stage":"export"'
    dr_assert schedule_at_0030_sealed grep -Fq '"stage":"export","unix_seconds":88200' "$scenario/first"
    dr_assert drift_healthy grep -Fq '"detail":{"outcome":"PASS"},"exit":0,"stage":"deploy-check --running"' "$scenario/first"
    dr_wait "$dr_pid" "$scenario/first" 'independent_approval_missing_or_mismatched'
    dr_clock 181801
    dr_wait "$dr_pid" "$scenario/first" '"stage":"tick","unix_seconds":181801'
    dr_assert missing_approval_no_current test ! -L "$scenario/export/current"
    dr_assert missing_approval_no_verified test -z "$(find "$scenario/export" -name VERIFIED)"
    dr_assert missing_approval_watermark_unchanged perl -MJSON::PP -0777 -ne 'exit !(decode_json($_)->{last_verified}==0)' "$scenario/export/.dr-serve/state.json"
    kill -TERM "$dr_pid"
    wait "$dr_pid"
    cat "$scenario/first"

    dr_prepare mutex 88200
    dr_inspect mutex '[{"Source":"/var/run/docker.sock"}]'
    mkdir "$scenario/bin"
    mkfifo -m 666 "$scenario/release-dump"
    chmod 777 "$scenario/bin"
    cat > "$scenario/bin/pg_dump" <<'SH'
#!/bin/bash
set -e
scenario=${0%/bin/pg_dump}
if [[ " $* " == *" --format=directory "* ]]; then
    touch "$scenario/bin/dump-started"
    read -r gate < "$scenario/release-dump"
fi
exec /usr/lib/postgresql/19/bin/pg_dump "$@"
SH
    chmod 755 "$scenario/bin/pg_dump"
    PATH="$scenario/bin:$PATH" dr_start first
    first=$dr_pid
    end=$((SECONDS+30))
    until [ -e "$scenario/bin/dump-started" ]; do
        if ! kill -0 "$first" 2>/dev/null || (( SECONDS >= end )); then
            cat "$scenario/first" >&2
            exit 1
        fi
        sleep 0.1
    done
    dr_start second
    dr_wait "$dr_pid" "$scenario/second" '"stage":"tick"'
    dr_assert mutex_second_busy grep -Fq '"outcome":"BUSY"' "$scenario/second"
    kill -TERM "$dr_pid"
    wait "$dr_pid"
    printf 'go\n' > "$scenario/release-dump"
    dr_wait "$first" "$scenario/first" '"exit":0,"stage":"export"'
    kill -TERM "$first"
    wait "$first"
    dr_assert mutex_first_only_candidate test "$(find "$scenario/export" -name manifest.json | wc -l)" -eq 1
    dr_assert drift_socket_refused grep -Fq '"outcome":"DRIFT","reasons":["docker_socket_bind:dr-serve"]},"exit":3' "$scenario/first"
    cat "$scenario/first" "$scenario/second"

    dr_prepare restart 88200
    dr_start first
    dr_wait "$dr_pid" "$scenario/first" 'independent_approval_missing_or_mismatched'
    dr_assert drift_missing_unknown grep -Fq '"admission":"HOLD","outcome":"UNKNOWN"},"exit":3' "$scenario/first"
    kill -KILL "$dr_pid"
    status=0
    wait "$dr_pid" || status=$?
    dr_assert restart_process_was_killed test "$status" -eq 137
    selected=$(find "$scenario/export" -mindepth 1 -maxdepth 1 -name '*-candidate')
    pin=$(sha256sum "$selected/manifest.json" | cut -d' ' -f1)
    grant_publication "$selected"
    recovery_epoch no "$scenario/export" "$scenario/registry"
    generation=$(basename "$selected" -candidate)
    printf '{"manifest_sha256":"%s","recovery_epoch":%s}\n' "$pin" "$epoch" > "$scenario/approvals/$generation.json"
    dr_start resumed
    dr_wait "$dr_pid" "$scenario/resumed" '"stage":"tick"'
    dr_assert restart_published_same_candidate grep -Fq '"outcome":"SCRATCH_PUBLISHED"' "$scenario/resumed"
    dr_assert restart_current test "$(readlink "$scenario/export/current" || true)" = "$(basename "$selected")"
    dr_assert restart_pin test "$(cat "$selected/VERIFIED" 2>/dev/null || true)" = "$pin"
    kill -TERM "$dr_pid"
    wait "$dr_pid"
    dr_start after_commit
    dr_wait "$dr_pid" "$scenario/after_commit" '"stage":"tick"'
    kill -TERM "$dr_pid"
    wait "$dr_pid"
    dr_assert restart_same_slot_no_duplicate test "$(find "$scenario/export" -name manifest.json | wc -l)" -eq 1
    dr_assert restart_verified_watermark perl -MJSON::PP -0777 -ne 'exit !(decode_json($_)->{last_verified}>0)' "$scenario/export/.dr-serve/state.json"
    cat "$scenario/first" "$scenario/resumed" "$scenario/after_commit"
    test "$dr_failures" -eq 0
)

capture_publication
previous=$selected
previous_pin=$pin
recovery_epoch
require_output '"outcome":"SCRATCH_PUBLISHED"' publish
capture_publication
refuse 'missing required flag --manifest-pin' handoff backup publish --candidate "$selected"
refuse 'independent manifest pin differs' handoff backup publish --candidate "$selected" --manifest-pin untrusted
test ! -e "$selected/VERIFIED"
test "$(readlink "$root/publication/current")" = "$(basename "$previous")"
psql -Xqv ON_ERROR_STOP=1 <<'SQL'
BEGIN;
SELECT tenant_id AS tenant FROM control.tenants WHERE name='synthetic-a' \gset
SELECT set_config('humaux.tenant_id', :'tenant', true),
       set_config('humaux.user_id','aaaaaaaa-0000-4000-8000-000000000001',true);
SET LOCAL ROLE role_gateway;
SELECT control.deletion_request_freeze(:'tenant','MEMORY',
    ARRAY['aaaaaaaa-5000-4000-8000-000000000001'::uuid]) AS request \gset
RESET ROLE;
SELECT encode(sha256(convert_to('humaux.deletion.confirm.v1' || chr(10) || scope_kind, 'UTF8')
    || decode('00','hex') || manifest_hash), 'hex') AS digest
FROM control.deletion_requests WHERE deletion_request_id=:'request' \gset
INSERT INTO control.confirm_tokens(tenant_id,user_id,operation,target_id,nonce_sha256,expires_at,workspace_id,request_sha256)
VALUES (:'tenant','aaaaaaaa-0000-4000-8000-000000000001','memory.forget',:'request',
    decode(repeat('ab',32),'hex'),clock_timestamp()+interval '1 hour',
    'aaaaaaaa-2000-4000-8000-000000000001',decode(:'digest','hex'));
SET LOCAL ROLE role_gateway;
SELECT control.deletion_request_accept(:'request',decode(repeat('ab',32),'hex'),'memory.forget',
   decode(:'digest','hex'),'aaaaaaaa-2000-4000-8000-000000000001','aaaaaaaa-3000-4000-8000-000000000001');
COMMIT;
SQL
recovery_epoch
psql -Xqv ON_ERROR_STOP=1 -c 'COPY control.erasure_journal_v2 TO STDOUT' > "$root/saved-replay"
psql -Xqv ON_ERROR_STOP=1 -c 'DELETE FROM control.erasure_journal_v2'
refuse 'journal chain or confirmation inventory is unproved' publish
test "$(readlink "$root/publication/current")" = "$(basename "$previous")"
test ! -e "$selected/VERIFIED"
test "$(cat "$previous/VERIFIED")" = "$previous_pin"
psql -Xqv ON_ERROR_STOP=1 -c 'COPY control.erasure_journal_v2 FROM STDIN' < "$root/saved-replay"
cat > "$root/bin/pg_ctl" <<'SH'
#!/bin/bash
set -e
if [ "${!#}" = stop ]; then
    PGHOST=${2%/data} PGUSER=postgres PGDATABASE=humaux_thread_ci_candidate \
        psql -XAtv ON_ERROR_STOP=1 -c "
        SELECT (SELECT count(*) FROM private.memory_records
                   WHERE memory_id='aaaaaaaa-5000-4000-8000-000000000001'),
               (SELECT count(*) FROM control.tenants WHERE name='synthetic-b');" \
        > "${0%/bin/pg_ctl}/handoff/erasure-witness"
    PGHOST=${2%/data} PGUSER=postgres PGDATABASE=humaux_thread_ci_candidate \
        psql -XAtv ON_ERROR_STOP=1 -c "
        SELECT (SELECT count(*) FROM control.recovered_operation_keys),
               (SELECT count(*) FROM control.recovered_usage_keys),
               (SELECT count(*) FROM private.evidence_objects
                  WHERE evidence_id='aaaaaaaa-4000-4000-8000-000000000001' AND payload_sha256 IS NULL);" \
        > "${0%/bin/pg_ctl}/handoff/retirement-witness"
    PGHOST=${2%/data} PGUSER=postgres PGDATABASE=humaux_thread_ci_candidate \
        psql -XAtv ON_ERROR_STOP=1 -c "SELECT count(*) FROM private.memory_records
            WHERE memory_id='aaaaaaaa-5000-4000-8000-000000000003'" \
        > "${0%/bin/pg_ctl}/handoff/tail-witness"
fi
exec /usr/lib/postgresql/19/bin/pg_ctl "$@"
SH
chmod 755 "$root/bin/pg_ctl"
PATH="$root/bin:$PATH" require_output '"outcome":"SCRATCH_PUBLISHED"' publish
test "$(cat "$root/handoff/erasure-witness")" = '0|1'
test "$(readlink "$root/publication/current")" = "$(basename "$selected")"
test -d "$previous"
grant_publication "$previous"
refuse 'scratch restore requires the current generation' handoff restore knowledge --from "$previous"
refuse 'scratch publication predecessor changed' handoff backup publish --candidate "$previous" --manifest-pin "$previous_pin"
grant_publication "$selected"
PATH="$root/bin:$PATH" handoff restore knowledge --from "$selected" | grep -Fq '"outcome":"SCRATCH_RESTORED"'
test "$(cat "$root/handoff/erasure-witness")" = '0|1'
test "$(psql -XAtc 'SELECT count(*) FROM control.erasure_journal_v2')" = 1

# Present an independently recoverable cutover after the candidate, with a settled pair
# excluded from C7. The gateway fixture exercises the original retirement transaction.
psql -Xqv ON_ERROR_STOP=1 <<'SQL'
BEGIN;
SET LOCAL session_replication_role = replica;
SELECT tenant_id AS tenant FROM control.tenants WHERE name='synthetic-a' \gset
SELECT 'aaaaaaaa-4000-4000-8000-000000000001'::uuid AS evidence,
       'aaaaaaaa-6000-4000-8000-000000000001'::uuid AS deletion,
       'aaaaaaaa-6100-4000-8000-000000000001'::uuid AS usage,
       'aaaaaaaa-6200-4000-8000-000000000001'::uuid AS reservation,
       'aaaaaaaa-6300-4000-8000-000000000001'::uuid AS event,
       'aaaaaaaa-6400-4000-8000-000000000001'::uuid AS principal,
       'aaaaaaaa-2000-4000-8000-000000000001'::uuid AS scope \gset
INSERT INTO control.deletion_requests
    (deletion_request_id,tenant_id,scope_kind,scope_id,requested_by,manifest_hash,confirm_token_id,logical_deleted_at)
VALUES (:'deletion',:'tenant','EVIDENCE_CLOSURE',:'evidence','aaaaaaaa-0000-4000-8000-000000000001',
    sha256(convert_to('humaux.deletion.manifest.v1'||chr(10)||'EVIDENCE','UTF8')
            || decode('00','hex') || uuid_send(:'evidence')),uuidv7(),CURRENT_TIMESTAMP);
INSERT INTO control.deletion_targets (tenant_id,request_id,kind,id)
VALUES (:'tenant',:'deletion','EVIDENCE',:'evidence');
WITH record AS (
    SELECT h.generation, h.record_no+1 AS record_no, h.record_sha256 AS previous_sha256,
           NULL::bytea AS record_sha256, d.deletion_request_id AS request_id, d.scope_kind,
           (extract(epoch FROM d.logical_deleted_at)*1000000)::bigint AS confirmed_at_micros,
           d.manifest_hash AS manifest_sha256,
           jsonb_build_array(jsonb_build_object('kind','EVIDENCE',
               'sha256',private.erasure_journal_v2_target_hash('EVIDENCE',:'evidence'))) AS typed_targets
      FROM control.erasure_journal_v2_head h CROSS JOIN control.deletion_requests d
     WHERE h.singleton AND d.deletion_request_id=:'deletion'
), appended AS (
    INSERT INTO control.erasure_journal_v2
    SELECT generation,record_no,previous_sha256,
           private.erasure_journal_v2_record_hash(jsonb_populate_record(NULL::control.erasure_journal_v2,to_jsonb(r))),
           request_id,scope_kind,confirmed_at_micros,manifest_sha256,typed_targets
      FROM record r RETURNING record_no,record_sha256
)
UPDATE control.erasure_journal_v2_head h SET record_no=a.record_no,record_sha256=a.record_sha256
  FROM appended a WHERE h.singleton;
INSERT INTO control.quota_windows
    (tenant_id,entitlement_key,window_start,window_end,hard_limit,consumed)
VALUES (:'tenant','bmo',CURRENT_TIMESTAMP,CURRENT_TIMESTAMP+interval '1 hour',5,1);
INSERT INTO control.usage_reservations
    (tenant_id,principal_id,request_id,reservation_id,operation,entitlement_key,window_start,units,status,
     expires_at,finished_at,fingerprint_retired_by)
VALUES (:'tenant',:'principal',:'usage',:'reservation','remember.put','bmo',CURRENT_TIMESTAMP,1,'CONSUMED',
        CURRENT_TIMESTAMP+interval '1 hour',CURRENT_TIMESTAMP,:'event');
SET LOCAL session_replication_role = origin;
INSERT INTO control.audit_events (tenant_id,actor_id,actor_type,action,resource_type,resource_id,result,request_id)
VALUES (:'tenant',:'principal','agent','MCP_REQUEST_FINISHED','operation','remember.put','OK',:'usage')
RETURNING audit_event_id AS original_audit \gset
SET LOCAL session_replication_role = replica;
INSERT INTO control.operation_receipts
    (tenant_id,principal_id,scope_kind,scope_id,workspace_id,operation,idempotency_key,request_id,reservation_id,
     domain,projection_kind,projection_version,stream_seq,commit_seq,audit_event_id,replay_expires_at,
     fingerprint_retired_by)
VALUES (:'tenant',:'principal','workspace',:'scope',:'scope','remember.put','synthetic-retired-key',:'usage',
        :'reservation','scratch','memory','1',1,1,:'original_audit',CURRENT_TIMESTAMP+interval '1 hour',:'event');
INSERT INTO control.audit_events (audit_event_id,tenant_id,actor_type,action,resource_type,result,request_id)
VALUES (:'event',:'tenant','system','REQUEST_FINGERPRINT_RETIRED','deletion_request','OK',:'deletion');
INSERT INTO control.erasure_retirement_proofs
    (tenant_id,principal_id,scope_kind,scope_id,operation,idempotency_key,request_id,reservation_id,
     retirement_event,deletion_request,manifest_hash,evidence_id,entitlement_key,window_start,units,finished_at)
SELECT :'tenant',:'principal','workspace',:'scope','remember.put','synthetic-retired-key',:'usage',:'reservation',
       :'event',:'deletion',manifest_hash,:'evidence','bmo',CURRENT_TIMESTAMP,1,CURRENT_TIMESTAMP
  FROM control.deletion_requests WHERE deletion_request_id=:'deletion';
COMMIT;
SQL
recovery_epoch
capture_ack() {
    runuser -u postgres -- /maintenance backup retirement-cutover \
        --identity-source-socket "$PGHOST" --identity-source-database "$PGDATABASE"
}
capture_ack > "$root/signer/ack"
ack_path=$(perl -MJSON::PP -0777 -ne '$a=decode_json($_);
    print join("-", @{$a->{cutover}}[0,1], $a->{retirement_upto}) . ".cms"' "$root/signer/ack")
seal_ack() {
    local issuer=$1 input=$2
    openssl cms -sign -binary -nodetach -in "$root/signer/$input" -outform DER \
        -signer "$root/$issuer.crt" -inkey "$root/signer/$issuer.key" -out "$root/signer/sealed"
    install -o postgres -m 600 "$root/signer/sealed" "$root/retirement-registry/.staged"
    sync "$root/retirement-registry/.staged"
    mv "$root/retirement-registry/.staged" "$root/retirement-registry/$ack_path"
    sync -f "$root/retirement-registry"
}
restore_with_ack() {
    handoff restore knowledge --from "$selected" --retirement-registry "$root/retirement-registry" \
        --retirement-signer "$root/m19.crt"
}
refuse 'fenced retirement acknowledgment missing' restore_with_ack
seal_ack unrelated ack
refuse 'retirement evidence signature refused' restore_with_ack
for fault in stale-counter stale-cutover incomplete-set extra-fingerprint tenant scope missing-key split-pair; do
    FAULT="$fault" perl -MJSON::PP -0777 -ne '
        $v=decode_json($_); $fault=$ENV{FAULT};
        if ($fault eq "stale-counter") {$v->{retirement_upto}--;}
        if ($fault eq "stale-cutover") {$v->{cutover}[1]--;}
        if ($fault eq "incomplete-set") {$v->{proofs}=[];}
        if ($fault eq "extra-fingerprint") {$v->{proofs}[0]{request_fingerprint}="obsolete";}
        if ($fault eq "tenant") {$v->{proofs}[0]{tenant_id}="aaaaaaaa-6500-4000-8000-000000000001";}
        if ($fault eq "scope") {$v->{proofs}[0]{scope_id}="aaaaaaaa-6500-4000-8000-000000000001";}
        if ($fault eq "missing-key") {delete $v->{proofs}[0]{idempotency_key};}
        if ($fault eq "split-pair") {delete $v->{proofs}[0]{request_id};}
        print encode_json($v);
    ' "$root/signer/ack" > "$root/signer/mutated"
    seal_ack m19 mutated
    printf 'G2 proof fault: %s\n' "$fault"
    refuse 'signed retirement acknowledgment differs from the fenced cutover' restore_with_ack
done
seal_ack m19 ack
PATH="$root/bin:$PATH" require_output '"outcome":"SCRATCH_RESTORED"' restore_with_ack
test "$(cat "$root/handoff/erasure-witness")" = '0|1'
test "$(cat "$root/handoff/retirement-witness")" = '1|1|1'
printf 'G2 signed retired-key barriers and erased anchor survived scratch restore\n'

createdb --template "$PGDATABASE" humaux_thread_ci_candidate
PGDATABASE=humaux_thread_ci_candidate psql -Xqv ON_ERROR_STOP=1 <<'SQL'
COMMENT ON DATABASE humaux_thread_ci_candidate IS 'humaux-dr-01b-scratch';
BEGIN;
SET LOCAL session_replication_role = replica;
UPDATE control.operation_receipts r SET request_fingerprint=repeat('a',64), fingerprint_retired_by=NULL,
    evidence_id=p.evidence_id FROM control.erasure_retirement_proofs p
    WHERE p.reservation_id=r.reservation_id;
UPDATE control.usage_reservations SET request_fingerprint=repeat('a',64), fingerprint_retired_by=NULL;
DELETE FROM control.audit_events a USING control.erasure_retirement_proofs p
 WHERE (a.tenant_id,a.audit_event_id)=(p.tenant_id,p.retirement_event);
INSERT INTO ops.outbox (tenant_id,commit_seq,stream_seq,event_type,evidence_id,status)
    SELECT tenant_id,1,1,'EVIDENCE_ACCEPTED',evidence_id,'DONE' FROM control.erasure_retirement_proofs;
COMMIT;
SQL
legacy_reconcile() {
    PGDATABASE=humaux_thread_ci_candidate psql -XAtqv ON_ERROR_STOP=1 <<'SQL'
BEGIN;
SET LOCAL TIME ZONE 'UTC';
SELECT control.stage_scratch_erasure_checkpoint(h.generation,h.record_no,h.record_sha256,
       h.generation,h.record_no,h.record_sha256,
       ARRAY(SELECT request_id FROM control.erasure_journal_v2 ORDER BY request_id))
    FROM control.erasure_journal_v2_head h;
SELECT jsonb_agg(to_jsonb(p) ORDER BY p.ordinal) AS proofs FROM control.erasure_retirement_proofs p \gset
SELECT jsonb_agg(to_jsonb(j) ORDER BY j.record_no) AS records FROM control.erasure_journal_v2 j \gset
"#;

// dep: PostgreSQL(role_migration_owner) — apply the signed pair after validating the same cutover.
const RESTRICTED_RECONCILE: &str = r#"
SET LOCAL ROLE role_migration_owner;
SELECT control.stage_scratch_retirements(:'proofs', :'records');
SELECT control.stage_scratch_retirements(:'proofs', :'records');
"#;

// dep: PostgreSQL(role_maintenance) — the original unmodified 0332 replay door.
const RESTRICTED_REPLAY: &str = r#"
SET LOCAL ROLE role_maintenance;
SELECT control.replay_erasure_journal(:'records');
COMMIT;
SQL
}
PGDATABASE=humaux_thread_ci_candidate psql -Xqv ON_ERROR_STOP=1 -c \
    "SET session_replication_role=replica; UPDATE control.usage_reservations SET units=2"
refuse 'ERASURE_RETIREMENT_SETTLEMENT_UNPROVED' legacy_reconcile
test "$(PGDATABASE=humaux_thread_ci_candidate psql -XAtc \
    "SELECT count(*) FROM control.operation_receipts WHERE request_fingerprint IS NOT NULL")" = 1
PGDATABASE=humaux_thread_ci_candidate psql -Xqv ON_ERROR_STOP=1 -c \
    "SET session_replication_role=replica; UPDATE control.usage_reservations SET units=1"
legacy_reconcile | grep -Fxq 'ERASURE_REPLAY_VERIFIED'
test "$(PGDATABASE=humaux_thread_ci_candidate psql -XAtc \
    "SELECT count(*) FROM control.operation_receipts r JOIN control.usage_reservations u USING (reservation_id)
       JOIN control.erasure_retirement_proofs p USING (reservation_id)
       WHERE r.request_fingerprint IS NULL AND u.request_fingerprint IS NULL
         AND r.fingerprint_retired_by=p.retirement_event AND u.fingerprint_retired_by=p.retirement_event
         AND r.evidence_id IS NULL AND (u.units,u.window_start,u.finished_at)=(p.units,p.window_start,p.finished_at)")" = 1
test "$(PGDATABASE=humaux_thread_ci_candidate psql -XAtc \
    "SELECT (SELECT count(*) FROM control.audit_events WHERE action='REQUEST_FINGERPRINT_RETIRED'),
            (SELECT consumed FROM control.quota_windows WHERE entitlement_key='bmo')")" = '1|1'
dropdb humaux_thread_ci_candidate

# The journal and its receipt are C7-excluded. A settlement proof must
# recover both barriers even if the settled daily journal leaf is no longer present.
createdb --template "$PGDATABASE" humaux_thread_ci_candidate
PGDATABASE=humaux_thread_ci_candidate psql -Xqv ON_ERROR_STOP=1 <<'SQL'
COMMENT ON DATABASE humaux_thread_ci_candidate IS 'humaux-dr-01b-scratch';
BEGIN;
SET LOCAL session_replication_role = replica;
DELETE FROM control.operation_receipts r USING control.erasure_retirement_proofs p
 WHERE r.reservation_id=p.reservation_id;
DELETE FROM control.usage_reservations u USING control.erasure_retirement_proofs p
 WHERE u.reservation_id=p.reservation_id;
UPDATE control.erasure_retirement_proofs
 SET journal_event_id='aaaaaaaa-6500-4000-8000-000000000001', reservation_id=NULL,
     entitlement_key='mcp.billable_operations.per_period';
COMMIT;
SQL
legacy_reconcile | grep -Fxq 'ERASURE_REPLAY_VERIFIED'
test "$(PGDATABASE=humaux_thread_ci_candidate psql -XAtc "
    SELECT (SELECT count(*) FROM control.recovered_operation_keys),
           (SELECT count(*) FROM control.recovered_usage_keys
               WHERE reservation_id IS NULL AND journal_event_id='aaaaaaaa-6500-4000-8000-000000000001'),
           (SELECT count(*) FROM ops.usage_journal)")" = '1|1|0'
dropdb humaux_thread_ci_candidate

"#;

// dep: PostgreSQL(role_maintenance) — record the durable first receipt and run the real purge door.
const RESTRICTED_ARCHIVE: &str = r#"
older=$(basename "$previous" -candidate)
grant_publication "$previous"
cp -a "$root/cutover-auth" "$root/authorities/$older"
cp -a "$root/cutover-key-service" "$root/authorities/$older-key"
ln -sfn "$root/authorities/$older-key/open" "$root/authorities/$older/open"
grant_publication "$selected"
psql -Xqv ON_ERROR_STOP=1 <<'SQL'
BEGIN;
SELECT deletion_request_id AS request, tenant_id AS tenant, logical_deleted_at AS confirmed,
       encode(sha256(uuid_send(scope_id)), 'hex') AS target
  FROM control.deletion_requests WHERE scope_kind='MEMORY' AND logical_deleted_at IS NOT NULL \gset
SELECT set_config('humaux.tenant_id', :'tenant', true);
SET LOCAL ROLE role_maintenance;
SELECT control.erasure_journal_record(:'request','MEMORY',ARRAY[:'target'],:'confirmed');
SELECT control.purge_deletion_request(:'request') = 'PG_PURGED' AS purged \gset
\if :purged
COMMIT;
\else
\quit 1
\endif
SQL
recovery_epoch yes
archived_generation=$(psql -XAtc 'SELECT generation FROM control.erasure_journal_v2_head')
recover_with_archive() {
    PATH="$root/bin:$PATH" handoff restore knowledge --from "$selected" \
        --retirement-registry "$root/retirement-registry" --retirement-signer "$root/m19.crt" \
        --recovery-source-root "$root/sources" --recovery-authorities "$root/authorities" "$@"
}
assert_online_journal() {
    local actual
    actual=$(psql -XAtc 'SELECT count(*) FROM control.erasure_journal_v2')
    test "$actual" = "$1" || { printf 'expected %s online records, got %s\n' "$1" "$actual" >&2; return 1; }
}
recover_with_archive | grep -Fq '"outcome":"SCRATCH_RESTORED"'
test "$(cat "$root/handoff/erasure-witness")" = '0|1'
assert_online_journal 2

mv "$registry/inventory.cms" "$root/signer/saved-inventory"
refuse 'independent generation inventory missing' recover_with_archive --prune-replay
sign_recovery unrelated "$root/signer/inventory" "$registry/inventory.cms"
refuse 'generation inventory signature refused' recover_with_archive --prune-replay
mv "$root/signer/saved-inventory" "$registry/inventory.cms"
mv "$registry/cutover.cms" "$root/signer/saved-cutover"
perl -MJSON::PP -0777 -ne '$v=decode_json($_); pop @{$v->{confirmations}}; print encode_json($v)' \
    "$root/signer/cutover" > "$root/signer/mutated-cutover"
sign_recovery cutover "$root/signer/mutated-cutover" "$registry/cutover.cms"
refuse 'signed cutover head, inventory epoch or confirmations differ' recover_with_archive --prune-replay
mv "$root/signer/saved-cutover" "$registry/cutover.cms"
mv "$registry/archive.cms" "$root/signer/withheld-archive"
refuse 'independent archive segment missing' recover_with_archive --prune-replay
mv "$root/signer/withheld-archive" "$registry/archive.cms"
mv "$registry/checkpoint.cms" "$root/signer/saved-checkpoint"
perl -MJSON::PP -0777 -ne '$v=decode_json($_); $v->{epoch}--; print encode_json($v)' \
    "$root/signer/checkpoint" > "$root/signer/older-checkpoint"
sign_recovery backup "$root/signer/older-checkpoint" "$registry/checkpoint.cms"
refuse 'archive checkpoint differs from the fenced inventory' recover_with_archive --prune-replay
mv "$root/signer/saved-checkpoint" "$registry/checkpoint.cms"
mv "$root/sources/retained" "$root/retained-offline"
refuse 'recovery source retained unavailable' recover_with_archive --prune-replay
mv "$root/retained-offline" "$root/sources/retained"
printf '%s\n' "$((epoch+1))" > "$root/sources/cursors/retained"
refuse 'recovery source cursor or artifact inventory differs' recover_with_archive --prune-replay
printf '%s\n' "$epoch" > "$root/sources/cursors/retained"
cp -a "$previous" "$root/sources/retained/$(basename "$previous")"
refuse 'recovery source cursor or artifact inventory differs' recover_with_archive --prune-replay
rm -rf "$root/sources/retained/$(basename "$previous")"
touch "$root/sources/wal/unproved-timeline"
refuse 'WAL and physical generation coverage unproved' recover_with_archive --prune-replay
rm "$root/sources/wal/unproved-timeline"
psql -Xqv ON_ERROR_STOP=1 -c "
    INSERT INTO ops.backup_sets (backup_label, manifest_sha256)
    VALUES ('20261006-000000F', sha256('synthetic backup'::bytea))"
refuse 'WAL and physical generation coverage unproved' recover_with_archive --prune-replay
assert_online_journal 2
psql -Xqv ON_ERROR_STOP=1 -c "
    DELETE FROM ops.backup_sets WHERE backup_label = '20261006-000000F'"
assert_online_journal 2
psql -Xqv ON_ERROR_STOP=1 <<'SQL'
CREATE FUNCTION private.b2_interrupt() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
  RAISE EXCEPTION 'B2_INJECTED_INTERRUPTION';
END;
$$;
CREATE TRIGGER b2_interrupt BEFORE DELETE ON control.erasure_journal_v2
FOR EACH ROW EXECUTE FUNCTION private.b2_interrupt();
SQL
refuse 'B2_INJECTED_INTERRUPTION' recover_with_archive --prune-replay
assert_online_journal 2
test "$(readlink "$root/publication/current")" = "$(basename "$selected")"
psql -Xqv ON_ERROR_STOP=1 -c 'DROP TRIGGER b2_interrupt ON control.erasure_journal_v2'
require_output '"removed":2' recover_with_archive --prune-replay
assert_online_journal 0
recover_with_archive | grep -Fq '"outcome":"SCRATCH_RESTORED"'
test "$(cat "$root/handoff/erasure-witness")" = '0|1'
test "$(cat "$root/handoff/retirement-witness")" = '1|1|1'
recover_with_archive --prune-replay | grep -Fq '"removed":0'
assert_online_journal 0

completion_request=$(psql -XAtc "SELECT deletion_request_id FROM control.deletion_requests WHERE scope_kind='MEMORY' AND logical_deleted_at IS NOT NULL")
manifest=$(psql -XAtc "SELECT encode(manifest_hash,'hex') FROM control.deletion_requests WHERE deletion_request_id='$completion_request'")
refuse 'EFFECTIVE_COPY_CLEARANCE: a supported snapshot contains authorized payload' \
    recover_with_archive --complete-erasure "$completion_request"
stale_current=$selected
capture_publication
recovery_epoch reuse
require_output '"outcome":"SCRATCH_PUBLISHED"' handoff backup publish --candidate "$selected" --manifest-pin "$pin" \
    --retirement-registry "$root/retirement-registry" --retirement-signer "$root/m19.crt"
rm -rf "$stale_current" "$previous"
recovery_epoch reuse
require_output '"outcome":"SCRATCH_RESTORED"' recover_with_archive
assert_online_journal 0
inventory_digest=$(sha256sum "$registry/inventory.cms" | cut -d' ' -f1)
sign_completion_witness() {
    local kind=$1
    perl -MJSON::PP -e '
        my ($kind,$request,$manifest,$inventory)=@ARGV;
        print encode_json({format=>"humaux-erasure-completion-witness/1",kind=>$kind,
            request=>$request,manifest_sha256=>$manifest,inventory_digest=>$inventory});
    ' "$kind" "$completion_request" "$manifest" "$inventory_digest" > "$root/signer/completion"
    sign_recovery cutover "$root/signer/completion" "$registry/$completion_request-$kind.cms"
}
assert_completion() {
    local actual
    actual=$(psql -XAtc "SELECT (SELECT count(*) FROM control.erasure_complete_receipts WHERE request_id='$completion_request'),
       (SELECT state='COMPLETED' FROM control.deletion_requests WHERE deletion_request_id='$completion_request')")
    test "$actual" = "$1" || { printf 'expected completion %s, got %s\n' "$1" "$actual" >&2; return 1; }
}
require_output '"missing":["EFFECTIVE_COPY_CLEARANCE","OLD_WORK_FENCE"]' recover_with_archive --complete-erasure "$completion_request"
assert_completion '0|f'
sign_completion_witness work-drain
require_output '"missing":["EFFECTIVE_COPY_CLEARANCE"]' recover_with_archive --complete-erasure "$completion_request"
assert_completion '0|f'
sign_completion_witness copy-clearance
mv "$registry/$completion_request-work-drain.cms" "$root/signer/withheld-drain"
require_output '"missing":["OLD_WORK_FENCE"]' recover_with_archive --complete-erasure "$completion_request"
assert_completion '0|f'
mv "$root/signer/withheld-drain" "$registry/$completion_request-work-drain.cms"
psql -Xqv ON_ERROR_STOP=1 -c "COPY (SELECT * FROM control.erasure_ledger WHERE request_id='$completion_request') TO STDOUT" > "$root/saved-ledger"
psql -Xqv ON_ERROR_STOP=1 -c "DELETE FROM control.erasure_ledger WHERE request_id='$completion_request'"
require_output '"missing":["DURABLE_JOURNAL"]' recover_with_archive --complete-erasure "$completion_request"
assert_completion '0|f'
psql -Xqv ON_ERROR_STOP=1 -c 'COPY control.erasure_ledger FROM STDIN' < "$root/saved-ledger"
psql -Xqv ON_ERROR_STOP=1 -c "COPY (SELECT * FROM ops.deletion_plan_steps
  WHERE deletion_request_id='$completion_request' AND step='AUTHORITY_ROWS') TO STDOUT" > "$root/saved-step"
psql -Xqv ON_ERROR_STOP=1 -c "DELETE FROM ops.deletion_plan_steps WHERE deletion_request_id='$completion_request' AND step='AUTHORITY_ROWS'"
require_output '"missing":["PHYSICAL_PURGE"]' recover_with_archive --complete-erasure "$completion_request"
assert_completion '0|f'
psql -Xqv ON_ERROR_STOP=1 -c 'COPY ops.deletion_plan_steps FROM STDIN' < "$root/saved-step"
psql -Xqv ON_ERROR_STOP=1 <<'SQL'
BEGIN;
SET LOCAL session_replication_role = replica;
INSERT INTO private.memory_records(memory_id, tenant_id, memory_type, content,
    visibility_class, visibility_workspace_id, authority_class, confidence, status, asserted_at, epistemic_status)
SELECT 'aaaaaaaa-5000-4000-8000-000000000001', tenant_id, 'NOTE', '{"title":"injected surviving copy"}',
    'WORKSPACE_SHARED', 'aaaaaaaa-2000-4000-8000-000000000001', 'ProjectConstraint', 0.9, 'revoked', now(), 'SOURCE_REPORTED'
FROM control.tenants WHERE name='synthetic-a';
COMMIT;
SQL
require_output '"missing":["LIVE_CENSUS"]' recover_with_archive --complete-erasure "$completion_request"
assert_completion '0|f'
psql -Xqv ON_ERROR_STOP=1 -c "SET session_replication_role=replica;
    DELETE FROM private.memory_records WHERE memory_id='aaaaaaaa-5000-4000-8000-000000000001'"
psql -Xqv ON_ERROR_STOP=1 -c "
CREATE TRIGGER b2_interrupt BEFORE UPDATE ON control.deletion_requests
FOR EACH ROW WHEN (NEW.state='COMPLETED') EXECUTE FUNCTION private.b2_interrupt()"
refuse 'B2_INJECTED_INTERRUPTION' recover_with_archive --complete-erasure "$completion_request"
assert_completion '0|f'
psql -Xqv ON_ERROR_STOP=1 -c '
    DROP TRIGGER b2_interrupt ON control.deletion_requests;
    DROP FUNCTION private.b2_interrupt()'
require_output '"outcome":"erasure-complete"' recover_with_archive --complete-erasure "$completion_request"
assert_completion '1|t'
require_output '"outcome":"erasure-complete"' recover_with_archive --complete-erasure "$completion_request"
assert_completion '1|t'
"#;

// dep: PostgreSQL(role_gateway) — confirm the new tail through the original entry point.
const RESTRICTED_ARCHIVE_TAIL: &str = r#"

psql -Xqv ON_ERROR_STOP=1 <<'SQL'
BEGIN;
SELECT tenant_id AS tenant FROM control.tenants WHERE name='synthetic-a' \gset
INSERT INTO private.evidence_objects(evidence_id, tenant_id, evidence_kind, payload_sha256,
    data_class, origin_class, visibility_class, visibility_user_id, reasoning_domain_id)
VALUES ('aaaaaaaa-4000-4000-8000-000000000003', :'tenant', 'EVENT', decode(repeat('bd',32),'hex'),
    'INTERNAL','DirectUserInput','USER_PRIVATE','aaaaaaaa-0000-4000-8000-000000000001',
    'aaaaaaaa-4500-4000-8000-000000000001');
INSERT INTO private.memory_records(memory_id, tenant_id, memory_type, content,
    visibility_class, visibility_workspace_id, authority_class, confidence, status, asserted_at, epistemic_status)
VALUES ('aaaaaaaa-5000-4000-8000-000000000003', :'tenant', 'NOTE', '{"title":"erase after archived checkpoint"}',
    'WORKSPACE_SHARED','aaaaaaaa-2000-4000-8000-000000000001','ProjectConstraint',0.9,'active',now(),'SOURCE_REPORTED');
INSERT INTO private.memory_evidence(memory_id,evidence_id,role,grounding_mode)
VALUES ('aaaaaaaa-5000-4000-8000-000000000003','aaaaaaaa-4000-4000-8000-000000000003','PRIMARY','SNAPSHOT');
COMMIT;
SQL
stale_tail_current=$selected
capture_publication
psql -Xqv ON_ERROR_STOP=1 <<'SQL'
BEGIN;
SELECT tenant_id AS tenant FROM control.tenants WHERE name='synthetic-a' \gset
SELECT set_config('humaux.tenant_id', :'tenant', true),
       set_config('humaux.user_id','aaaaaaaa-0000-4000-8000-000000000001',true);
SET LOCAL ROLE role_gateway;
SELECT control.deletion_request_freeze(:'tenant','MEMORY',
    ARRAY['aaaaaaaa-5000-4000-8000-000000000003'::uuid]) AS request \gset
RESET ROLE;
SELECT encode(sha256(convert_to('humaux.deletion.confirm.v1' || chr(10) || scope_kind, 'UTF8')
    || decode('00','hex') || manifest_hash), 'hex') AS digest
FROM control.deletion_requests WHERE deletion_request_id=:'request' \gset
INSERT INTO control.confirm_tokens(tenant_id,user_id,operation,target_id,nonce_sha256,expires_at,workspace_id,request_sha256)
VALUES (:'tenant','aaaaaaaa-0000-4000-8000-000000000001','memory.forget',:'request',
    decode(repeat('bc',32),'hex'),clock_timestamp()+interval '1 hour',
    'aaaaaaaa-2000-4000-8000-000000000001',decode(:'digest','hex'));
SET LOCAL ROLE role_gateway;
SELECT control.deletion_request_accept(:'request',decode(repeat('bc',32),'hex'),'memory.forget',
    decode(:'digest','hex'),'aaaaaaaa-2000-4000-8000-000000000001','aaaaaaaa-3000-4000-8000-000000000001');
COMMIT;
SQL
capture_ack > "$root/signer/ack"
ack_path=$(perl -MJSON::PP -0777 -ne '$a=decode_json($_);
    print join("-", @{$a->{cutover}}[0,1], $a->{retirement_upto}) . ".cms"' "$root/signer/ack")
seal_ack m19 ack
recovery_epoch reuse
PATH="$root/bin:$PATH" require_output '"outcome":"SCRATCH_PUBLISHED"' handoff backup publish \
    --candidate "$selected" --manifest-pin "$pin" --retirement-registry "$root/retirement-registry" \
    --retirement-signer "$root/m19.crt"
require_output '"outcome":"SCRATCH_RESTORED"' recover_with_archive
test "$(cat "$root/handoff/tail-witness")" = 0
assert_online_journal 1
tail_record=$(psql -XAtc "
    SELECT to_jsonb(j) FROM control.erasure_journal_v2 j
    WHERE j.generation = '$archived_generation' AND j.record_no = 3")
test -n "$tail_record"
rm -rf "$stale_tail_current"
recovery_epoch reuse
require_output '"removed":0' recover_with_archive --prune-replay
assert_online_journal 1
test "$(psql -XAtc 'SELECT to_jsonb(j) FROM control.erasure_journal_v2 j')" = "$tail_record"

"#;

// dep: PostgreSQL(role_maintenance) — issue a fresh window, separate from the archived pair.
const RESTRICTED_EC3_WINDOW: &str = r#"
ec3=$(psql -XAtqv ON_ERROR_STOP=1 <<'SQL'
\o /dev/null
BEGIN;
SELECT tenant_id AS tenant, 'aaaaaaaa-0000-4000-8000-000000000001'::uuid AS actor,
       'aaaaaaaa-2000-4000-8000-000000000001'::uuid AS workspace,
       'aaaaaaaa-3000-4000-8000-000000000001'::uuid AS principal,
       'mcp.billable_operations.per_period' AS bmo
FROM control.tenants WHERE name='synthetic-a' \gset
SELECT set_config('humaux.tenant_id', :'tenant', true);
INSERT INTO control.private_reasoning_domains(tenant_id,name,owner_user_id)
VALUES (:'tenant','ec3',:'actor') RETURNING reasoning_domain_id AS domain_id \gset
INSERT INTO control.memory_automation_policies(tenant_id,user_id,auto_distill_enabled)
VALUES (:'tenant',:'actor',false);
INSERT INTO control.entitlement_snapshots(tenant_id,effective)
VALUES (:'tenant',jsonb_build_object(:'bmo',jsonb_build_object('limit',1,'period','subscription_period',
    'charge_policy','success_only','period_start',now(),'period_end',now()+interval '1 hour')));
SET LOCAL ROLE role_maintenance;
SELECT control.issue_quota_window(:'tenant',:'bmo');
COMMIT;
"#;

// dep: PostgreSQL(role_gateway) — exercise the receipt trigger and confirm its exact private root.
const RESTRICTED_EC3_WRITE: &str = r#"
BEGIN;
SELECT set_config('humaux.tenant_id', :'tenant', true), set_config('humaux.user_id', :'actor', true);
SET LOCAL ROLE role_gateway;
SELECT control.assert_write_scope(:'principal',:'workspace');
SELECT uuidv7() AS usage_id, encode(sha256(convert_to(jsonb_build_object('action','put','content','ec3',
    'visibility_class','USER_PRIVATE','workspace_id',:'workspace')::text,'UTF8')),'hex') AS fingerprint \gset
SELECT pg_advisory_xact_lock(hashtextextended('operation-receipt:'||:'tenant'||':'||:'principal'||
    ':workspace:'||:'workspace'||':remember.put:ec3-put',0));
SELECT pg_advisory_xact_lock(hashtextextended('quota-request:'||:'tenant'||':'||:'usage_id',0));
UPDATE control.quota_windows SET reserved=reserved+1
WHERE tenant_id=:'tenant' AND entitlement_key=:'bmo' AND reserved+consumed<hard_limit
    AND window_start<=now() AND window_end>now()
RETURNING window_start AS starts,window_end AS expires \gset
INSERT INTO control.usage_reservations(tenant_id,principal_id,request_id,operation,request_fingerprint,
    entitlement_key,window_start,units,expires_at)
VALUES (:'tenant',:'principal',:'usage_id','remember.put',:'fingerprint',:'bmo',:'starts',1,:'expires')
RETURNING reservation_id AS reservation \gset
INSERT INTO private.evidence_objects(tenant_id,evidence_kind,payload_sha256,data_class,origin_class,
    origin_principal_id,visibility_class,visibility_user_id,reasoning_domain_id)
VALUES (:'tenant','EVENT',sha256('{"note":"ec3"}'::bytea),'INTERNAL','AuthenticatedAgent',
    :'principal','USER_PRIVATE',:'actor',:'domain_id') RETURNING evidence_id AS evidence \gset
INSERT INTO private.events(event_id,event_kind,payload) VALUES (:'evidence','MANUAL_NOTE','{"note":"ec3"}');
INSERT INTO projection.stream_checkpoints(tenant_id,scope_kind,scope_id,domain,projection_kind,projection_version)
VALUES (:'tenant','workspace',:'workspace','ec3','memory','1');
UPDATE projection.stream_checkpoints SET issued_highwater=issued_highwater+1
WHERE tenant_id=:'tenant' AND scope_id=:'workspace' AND domain='ec3'
RETURNING issued_highwater AS seq \gset
SELECT nextval('ops.commit_seq_seq') AS ticket \gset
SELECT EXISTS (SELECT FROM control.operation_receipts WHERE tenant_id=:'tenant' AND commit_seq=:'ticket') AS occupied \gset
\if :occupied
SELECT nextval('ops.commit_seq_seq') AS ticket \gset
\endif
INSERT INTO projection.stream_log(tenant_id,scope_kind,scope_id,domain,projection_kind,projection_version,stream_seq,commit_seq)
VALUES (:'tenant','workspace',:'workspace','ec3','memory','1',:'seq',:'ticket');
INSERT INTO ops.outbox(tenant_id,commit_seq,stream_seq,event_type,evidence_id)
VALUES (:'tenant',:'ticket',:'seq','EVIDENCE_ACCEPTED',:'evidence');
UPDATE control.quota_windows SET reserved=reserved-1,consumed=consumed+1
WHERE tenant_id=:'tenant' AND entitlement_key=:'bmo' AND window_start=:'starts';
UPDATE control.usage_reservations SET status='CONSUMED',finished_at=clock_timestamp()
WHERE reservation_id=:'reservation' AND status='RESERVED' AND expires_at>clock_timestamp();
SELECT control.audit_event_insert(uuidv7(),clock_timestamp(),:'tenant','agent',:'principal',
    'MCP_REQUEST_FINISHED','operation','remember.put','OK',:'usage_id','','127.0.0.1','','{}',NULL,NULL,'{}') AS audit \gset
INSERT INTO control.operation_receipts(tenant_id,principal_id,user_id,workspace_id,scope_kind,scope_id,
    operation,idempotency_key,request_fingerprint,request_id,reservation_id,evidence_id,
    domain,projection_kind,projection_version,stream_seq,commit_seq,audit_event_id,replay_expires_at)
VALUES (:'tenant',:'principal',:'actor',:'workspace','workspace',:'workspace','remember.put','ec3-put',
    :'fingerprint',:'usage_id',:'reservation',:'evidence','ec3','memory','1',:'seq',:'ticket',:'audit',:'expires');
COMMIT;

BEGIN;
SELECT set_config('humaux.tenant_id', :'tenant', true), set_config('humaux.user_id', :'actor', true),
       set_config('humaux.principal_id', :'principal', true);
SET LOCAL ROLE role_gateway;
SELECT control.deletion_request_freeze(:'tenant','EVIDENCE_CLOSURE',ARRAY[:'evidence'::uuid]) AS deletion \gset
RESET ROLE;
SELECT encode(manifest_hash,'hex') AS manifest, sha256(uuid_send(uuidv7())) AS nonce,
       sha256(convert_to('humaux.deletion.confirm.v1'||chr(10)||scope_kind,'UTF8')
              ||decode('00','hex')||manifest_hash) AS digest
FROM control.deletion_requests WHERE deletion_request_id=:'deletion' \gset
INSERT INTO control.confirm_tokens(tenant_id,user_id,operation,target_id,nonce_sha256,expires_at,workspace_id,request_sha256)
VALUES (:'tenant',:'actor','memory.forget',:'deletion',:'nonce',now()+interval '1 hour',:'workspace',:'digest');
SET LOCAL ROLE role_gateway;
SELECT control.deletion_request_accept(:'deletion',:'nonce','memory.forget',:'digest',:'workspace',:'principal');
COMMIT;
\o
\echo :deletion :manifest :evidence :reservation
SQL
)
read -r completion_request manifest ec3_root ec3_reservation <<< "$ec3"
"#;

// dep: PostgreSQL(role_maintenance) — ADR-0092 D-B requires the purge and both receipts on this request.
const RESTRICTED_EC3_COMPLETE: &str = r#"
ec3_pair() {
    psql -XAtqv ON_ERROR_STOP=1 -c "
        SELECT jsonb_build_array(to_jsonb(r)-ARRAY['request_fingerprint','fingerprint_retired_by','evidence_id'],
            to_jsonb(u)-ARRAY['request_fingerprint','fingerprint_retired_by'],to_jsonb(q))
        FROM control.operation_receipts r
        JOIN control.usage_reservations u USING (tenant_id,principal_id,operation,request_id,reservation_id)
        JOIN control.quota_windows q ON (q.tenant_id,q.entitlement_key,q.window_start) =
            (u.tenant_id,u.entitlement_key,u.window_start)
        JOIN ops.outbox o ON (o.tenant_id,o.commit_seq)=(r.tenant_id,r.commit_seq)
        JOIN projection.stream_log s ON (s.tenant_id,s.commit_seq)=(o.tenant_id,o.commit_seq)
        WHERE r.reservation_id='$ec3_reservation' AND r.idempotency_key='ec3-put'
          AND r.status='COMMITTED' AND u.status='CONSUMED' AND u.units=1 AND u.finished_at IS NOT NULL
          AND q.consumed=1 AND q.reserved=0 AND o.evidence_id='$ec3_root' AND o.status='DONE'
          AND o.distill_schedule_result='SKIP_DISABLED' AND s.state='TOMBSTONED'"
}
settlement=$(ec3_pair)
test -n "$settlement" || { echo 'EC3 settled pair or work fence missing' >&2; exit 1; }
psql -Xqv ON_ERROR_STOP=1 -v deletion="$completion_request" -v evidence="$ec3_root" \
    -v manifest="$manifest" -v reservation="$ec3_reservation" <<'SQL'
BEGIN;
SELECT d.tenant_id AS tenant,d.logical_deleted_at AS confirmed,encode(sha256(uuid_send(t.id)),'hex') AS target
FROM control.deletion_requests d JOIN control.deletion_targets t
  ON (t.tenant_id,t.request_id,t.kind,t.id)=(d.tenant_id,d.deletion_request_id,'EVIDENCE',d.scope_id)
JOIN control.operation_receipts r ON (r.tenant_id,r.principal_id,r.evidence_id)=(t.tenant_id,t.erasure_principal_id,t.id)
JOIN control.usage_reservations u USING (reservation_id)
WHERE d.deletion_request_id=:'deletion' AND d.scope_kind='EVIDENCE_CLOSURE' AND t.id=:'evidence'
  AND d.manifest_hash=decode(:'manifest','hex') AND d.logical_deleted_at IS NOT NULL AND d.confirm_token_id IS NOT NULL
  AND r.reservation_id=:'reservation' AND u.request_fingerprint=r.request_fingerprint
  AND private.evidence_closure_fingerprint_pending(d.tenant_id,ARRAY[t.id]) \gset
SELECT set_config('humaux.tenant_id', :'tenant', true) \gset
SET LOCAL ROLE role_maintenance;
SELECT control.erasure_journal_record(:'deletion','EVIDENCE_CLOSURE',ARRAY[:'target'],:'confirmed') \gset
COMMIT;
BEGIN;
SELECT set_config('humaux.tenant_id', :'tenant', true) \gset
SET LOCAL ROLE role_maintenance;
SELECT control.purge_deletion_request(:'deletion') = 'PG_PURGED' AS purged \gset
\if :purged
COMMIT;
\else
\echo EC3 purge refused
\quit 1
\endif
SQL
test "$(ec3_pair)" = "$settlement" || { echo 'EC3 settlement changed on purge' >&2; exit 1; }
retired=$(psql -XAtqv ON_ERROR_STOP=1 -c "
    SELECT count(*) FROM control.erasure_retirement_proofs p
    JOIN control.operation_receipts r USING (tenant_id,principal_id,scope_kind,scope_id,operation,idempotency_key,request_id,reservation_id)
    JOIN control.usage_reservations u USING (tenant_id,principal_id,operation,request_id,reservation_id)
    JOIN ops.deletion_plan_steps s ON (s.tenant_id,s.deletion_request_id)=(p.tenant_id,p.deletion_request)
    WHERE p.deletion_request='$completion_request' AND p.evidence_id='$ec3_root' AND p.reservation_id='$ec3_reservation'
      AND p.manifest_hash=decode('$manifest','hex') AND r.evidence_id IS NULL
      AND r.request_fingerprint IS NULL AND u.request_fingerprint IS NULL
      AND r.fingerprint_retired_by=p.retirement_event AND u.fingerprint_retired_by=p.retirement_event
      AND (u.entitlement_key,u.window_start,u.units,u.finished_at)=(p.entitlement_key,p.window_start,p.units,p.finished_at)
      AND s.step='AUTHORITY_ROWS' AND s.outcome='DONE' AND s.detail IS NULL
      AND EXISTS (SELECT FROM private.evidence_closure_pg_census(p.tenant_id,p.deletion_request,ARRAY[p.evidence_id])
                  WHERE payload_cleared AND NOT request_fingerprint_pending)")
test "$retired" = 1 || { echo 'EC3 exact retirement or census missing' >&2; exit 1; }
assert_completion '0|f'

capture_ack > "$root/signer/ack"
ack_path=$(perl -MJSON::PP -0777 -ne '$a=decode_json($_);
    print join("-", @{$a->{cutover}}[0,1], $a->{retirement_upto}) . ".cms"' "$root/signer/ack")
seal_ack m19 ack
stale_ec3=$selected
capture_publication
recovery_epoch reuse
require_output '"outcome":"SCRATCH_PUBLISHED"' handoff backup publish --candidate "$selected" --manifest-pin "$pin" \
    --retirement-registry "$root/retirement-registry" --retirement-signer "$root/m19.crt"
rm -rf "$stale_ec3"
recovery_epoch reuse
inventory_digest=$(sha256sum "$registry/inventory.cms" | cut -d' ' -f1)
sign_completion_witness copy-clearance
held=$(recover_with_archive --complete-erasure "$completion_request") ||
    { echo 'EC3 incomplete proof call failed' >&2; exit 1; }
assert_completion '0|f'
test "$(ec3_pair)" = "$settlement" || { echo 'EC3 hold changed settlement' >&2; exit 1; }
test "$(psql -XAtqv ON_ERROR_STOP=1 -c "
    SELECT count(*) FROM control.deletion_requests WHERE deletion_request_id='$completion_request'
      AND scope_kind='EVIDENCE_CLOSURE' AND scope_id='$ec3_root' AND manifest_hash=decode('$manifest','hex')
      AND logical_deleted_at IS NOT NULL AND state='REQUESTED' AND completed_at IS NULL")" = 1 ||
    { echo 'EC3 confirmed request no longer pending' >&2; exit 1; }
test "$(cat "$root/handoff/retirement-witness")" = '2|2|1' || { echo 'EC3 restored key counts' >&2; exit 1; }
perl -MJSON::PP -0777 -ne '
    my $r=decode_json($_);
    die "EC3 first receipt missing\n" unless $r->{outcome} eq "HOLD" && $r->{first_receipt} eq "erasure-accepted";
    die "EC3_ONLY_OLD_WORK_FENCE got ".encode_json($r->{missing})."\n"
        unless encode_json($r->{missing}) eq q{["OLD_WORK_FENCE"]};
' <<< "$held"
sign_completion_witness work-drain
for attempt in issue replay; do
    result=$(recover_with_archive --complete-erasure "$completion_request") ||
        { echo "EC3 $attempt call failed" >&2; exit 1; }
    assert_completion '1|t'
    receipt=$(psql -XAtqv ON_ERROR_STOP=1 -v response="$result" -v deletion="$completion_request" -v manifest="$manifest" <<'SQL'
SELECT to_jsonb(c) FROM control.erasure_complete_receipts c
JOIN control.deletion_requests d ON (d.tenant_id,d.deletion_request_id,d.manifest_hash,d.completed_at) =
    (c.tenant_id,c.request_id,c.manifest_sha256,c.issued_at)
WHERE c.request_id=:'deletion' AND c.manifest_sha256=decode(:'manifest','hex') AND d.state='COMPLETED'
  AND :'response'::jsonb=jsonb_build_object('outcome','erasure-complete','receipt',to_jsonb(c));
SQL
)
    test -n "$receipt" || { echo "EC3 $attempt receipt mismatch" >&2; exit 1; }
    if [ "$attempt" = issue ]; then issued=$receipt; fi
    test "$receipt" = "$issued" || { echo 'EC3 replay replaced receipt' >&2; exit 1; }
    test "$(ec3_pair)" = "$settlement" || { echo "EC3 $attempt changed settlement" >&2; exit 1; }
done
"#;

#[test]
fn restricted_credentials_are_sealed_and_checked_in_separate_identities() {
    let binary = env!("CARGO_BIN_EXE_humaux-maintenance");
    let project = format!("humaux-dr02-{}", uuid::Uuid::new_v4());
    let stage = std::env::temp_dir().join(&project);
    std::fs::create_dir(&stage).expect("create disposable handoff directory");
    let compose_file = stage.join("compose.json");
    let compose = serde_json::json!({"services":{"scratch":{
        "image":PG19, "entrypoint":["bash"], "network_mode":"none", "mem_limit":"1536m", "user":"root",
        "volumes":[
            {"type":"bind","source":binary,"target":"/maintenance","read_only":true},
            {"type":"bind","source":stage,"target":"/r82-admin/stage"},
            {"type":"bind","source":stage,"target":"/r82-read/stage","read_only":true}
        ]
    }}});
    std::fs::write(&compose_file, compose.to_string()).expect("write isolated Compose fixture");
    let script = [
        RESTRICTED,
        RESTRICTED_RECONCILE,
        RESTRICTED_REPLAY,
        RESTRICTED_ARCHIVE,
        RESTRICTED_ARCHIVE_TAIL,
        RESTRICTED_EC3_WINDOW,
        RESTRICTED_EC3_WRITE,
        RESTRICTED_EC3_COMPLETE,
    ]
    .concat();
    // dep: subprocess(docker) — ADR-0121 D-J: the fixture project has no network or Docker socket.
    let output = Command::new("docker")
        .args(["compose", "--project-name", &project, "-f"])
        .arg(compose_file)
        .args(["run", "--rm", "--no-deps", "-T", "scratch", "-euc", &script])
        .output();
    std::fs::remove_dir_all(&stage).expect("clean disposable handoff directory");
    let output = output.expect("Docker required for isolated PG19 restricted validation");
    assert!(
        output.status.success(),
        "isolated restricted rehearsal failed\n{}\n{}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr),
    );
    let stdout = String::from_utf8_lossy(&output.stdout);
    {
        use std::io::Write as _;
        let mut log = std::io::stdout().lock();
        for line in stdout.lines().filter(|line| {
            line.starts_with("DR-02 PASS ")
                || (line.starts_with("{\"detail\":") && line.contains("\"unix_seconds\":"))
        }) {
            writeln!(log, "{line}").expect("record isolated DR-02 evidence in CI");
        }
    }
    print!("{stdout}");
}

#[test]
fn exports_consistent_knowledge_without_publishing() {
    let binary = env!("CARGO_BIN_EXE_humaux-maintenance");
    // dep: subprocess(docker) — contain both synthetic postmasters without a network.
    let output = Command::new("docker")
        .args([
            "run",
            "--rm",
            "--network",
            "none",
            "--memory",
            "1536m",
            "--user",
            "postgres",
            "--mount",
            &format!("type=bind,source={binary},target=/maintenance,readonly"),
            "--entrypoint",
            "bash",
            PG19,
            "-euc",
            REHEARSAL,
        ])
        .output()
        .expect("Docker required for isolated PG19 validation");
    let stdout = String::from_utf8_lossy(&output.stdout);
    assert!(
        output.status.success(),
        "isolated export failed\n{stdout}\n{}",
        String::from_utf8_lossy(&output.stderr),
    );
    for line in stdout.lines().filter(|line| {
        line.starts_with("G-M23-")
            || line.starts_with("humaux-maintenance: scratch ")
            || *line == "humaux-maintenance: dump TOC differs from catalog data relations"
    }) {
        println!("{line}");
    }
}

const IDENTITY_CUTOVER: &str = r#"
umask 077
root=/tmp/hxidentity
mkdir "$root"
initdb -D "$root/data" --auth=trust --locale-provider=libc --lc-collate=en_US.utf8 --lc-ctype=en_US.utf8 >/dev/null
pg_ctl -D "$root/data" -l "$root/postgres.log" -o "-h '' -k $root" -w start >/dev/null
export PGHOST="$root" PGUSER=postgres PGDATABASE=humaux_thread_ci_identity
createdb "$PGDATABASE"
createdb humaux_thread_ci_candidate
/maintenance migrate --dev-placeholder-roles --dsn "host=$PGHOST user=postgres dbname=$PGDATABASE"
psql -qXv ON_ERROR_STOP=1 <<'SQL'
INSERT INTO control.users(user_id, state) VALUES ('cccccccc-0000-4000-8000-000000000003', 'ACTIVE');
INSERT INTO control.user_emails(user_id, original_email, canonical_email, verified_at)
VALUES ('cccccccc-0000-4000-8000-000000000003', 'held@example.invalid', 'held@example.invalid', now());
INSERT INTO control.users(user_id, state) VALUES ('dddddddd-0000-4000-8000-000000000004', 'ACTIVE');
INSERT INTO control.tenants(tenant_id, name, state)
VALUES ('dddddddd-1000-4000-8000-000000000004', 'synthetic-suspended', 'ACTIVE');
INSERT INTO control.memberships(tenant_id, user_id, role, state)
VALUES ('dddddddd-1000-4000-8000-000000000004', 'dddddddd-0000-4000-8000-000000000004', 'OWNER', 'ACTIVE');
INSERT INTO control.workspaces(tenant_id, workspace_id, name)
VALUES ('dddddddd-1000-4000-8000-000000000004', 'dddddddd-2000-4000-8000-000000000004', 'unproved');
INSERT INTO control.workspace_memberships(tenant_id, workspace_id, user_id, role, state)
VALUES ('dddddddd-1000-4000-8000-000000000004', 'dddddddd-2000-4000-8000-000000000004',
        'dddddddd-0000-4000-8000-000000000004', 'OWNER', 'SUSPENDED');
INSERT INTO control.users(user_id, state) VALUES ('eeeeeeee-0000-4000-8000-000000000005', 'ACTIVE');
INSERT INTO control.user_emails(user_id, original_email, canonical_email, verified_at)
VALUES ('eeeeeeee-0000-4000-8000-000000000005', 'uncovered@example.invalid', 'uncovered@example.invalid', now());
INSERT INTO control.tenants(tenant_id, name, state)
VALUES ('eeeeeeee-1000-4000-8000-000000000005', 'synthetic-uncovered', 'ACTIVE');
INSERT INTO control.memberships(tenant_id, user_id, role, state)
VALUES ('eeeeeeee-1000-4000-8000-000000000005', 'eeeeeeee-0000-4000-8000-000000000005', 'OWNER', 'ACTIVE');
INSERT INTO control.workspaces(tenant_id, workspace_id, name)
VALUES ('eeeeeeee-1000-4000-8000-000000000005', 'eeeeeeee-2000-4000-8000-000000000005', 'uncovered');
INSERT INTO control.workspace_memberships(tenant_id, workspace_id, user_id, role, state)
VALUES ('eeeeeeee-1000-4000-8000-000000000005', 'eeeeeeee-2000-4000-8000-000000000005',
        'eeeeeeee-0000-4000-8000-000000000005', 'OWNER', 'ACTIVE');
COMMENT ON DATABASE humaux_thread_ci_identity IS 'humaux-dr-01a-synthetic';
INSERT INTO control.users(user_id, state) VALUES
    ('aaaaaaaa-0000-4000-8000-000000000001', 'ACTIVE'), ('bbbbbbbb-0000-4000-8000-000000000002', 'ACTIVE');
INSERT INTO control.user_emails(user_id, original_email, canonical_email, verified_at) VALUES
    ('aaaaaaaa-0000-4000-8000-000000000001', 'old@example.invalid', 'old@example.invalid', now()),
    ('bbbbbbbb-0000-4000-8000-000000000002', 'other@example.invalid', 'other@example.invalid', now()),
    ('dddddddd-0000-4000-8000-000000000004', 'suspended@example.invalid', 'suspended@example.invalid', now());
INSERT INTO control.tenants(tenant_id, name, state) VALUES
    ('aaaaaaaa-1000-4000-8000-000000000001', 'synthetic-a', 'ACTIVE'),
    ('bbbbbbbb-1000-4000-8000-000000000002', 'synthetic-b', 'ACTIVE');
INSERT INTO control.memberships(tenant_id, user_id, role, state) VALUES
    ('aaaaaaaa-1000-4000-8000-000000000001', 'aaaaaaaa-0000-4000-8000-000000000001', 'OWNER', 'ACTIVE'),
    ('bbbbbbbb-1000-4000-8000-000000000002', 'bbbbbbbb-0000-4000-8000-000000000002', 'OWNER', 'ACTIVE');
INSERT INTO control.workspaces(tenant_id, workspace_id, name) VALUES
    ('aaaaaaaa-1000-4000-8000-000000000001', 'aaaaaaaa-2000-4000-8000-000000000001', 'revoked'),
    ('aaaaaaaa-1000-4000-8000-000000000001', 'aaaaaaaa-2000-4000-8000-000000000002', 'regranted'),
    ('bbbbbbbb-1000-4000-8000-000000000002', 'bbbbbbbb-2000-4000-8000-000000000002', 'unrelated');
INSERT INTO control.workspace_memberships(tenant_id, workspace_id, user_id, role)
SELECT w.tenant_id, w.workspace_id, m.user_id, 'OWNER' FROM control.workspaces w JOIN control.memberships m USING (tenant_id)
WHERE w.name NOT IN ('unproved', 'uncovered');
SQL
read -r generation revision < <(psql -AtXv ON_ERROR_STOP=1 -F ' ' -c 'SELECT * FROM control.scratch_identity_checkpoint()')
pg_dump -Fc --exclude-table-data=control.dr_identity_head --exclude-table-data=control.dr_identity_journal -f "$root/snapshot"
pg_restore -e -d humaux_thread_ci_candidate "$root/snapshot"
psql -qXv ON_ERROR_STOP=1 <<'SQL'
BEGIN;
SET LOCAL synchronous_commit = off;
UPDATE control.user_emails SET original_email='new@example.invalid', canonical_email='new@example.invalid'
WHERE canonical_email='old@example.invalid';
DO $$
BEGIN
    IF current_setting('synchronous_commit') <> 'on' THEN
        RAISE EXCEPTION 'R2B mailbox update can commit without durable journal evidence';
    END IF;
END;
$$;
UPDATE control.workspace_memberships SET state='REMOVED' WHERE tenant_id='aaaaaaaa-1000-4000-8000-000000000001';
UPDATE control.workspace_memberships SET state='ACTIVE' WHERE workspace_id='aaaaaaaa-2000-4000-8000-000000000002';
COMMIT;
SQL
pg_ctl -D "$root/data" -l "$root/postgres.log" -m fast -w restart >/dev/null
psql -qXv ON_ERROR_STOP=1 -d humaux_thread_ci_candidate -c "COMMENT ON DATABASE humaux_thread_ci_candidate IS 'humaux-dr-01b-scratch'"
cd "$root"
cat > apply.sql <<'SQL'
\set evidence `cat evidence.json`
WITH source_evidence AS (SELECT :'evidence'::jsonb AS payload)
SELECT control.scratch_apply_identity(payload || jsonb_build_object(
    'mailboxes', (payload->'mailboxes') || jsonb_build_array((
        SELECT to_jsonb(e) FROM control.user_emails e
        WHERE e.user_id = 'eeeeeeee-0000-4000-8000-000000000005')),
    'grants', (payload->'grants') || jsonb_build_array((
        SELECT to_jsonb(w) FROM control.workspace_memberships w
        WHERE w.workspace_id = 'eeeeeeee-2000-4000-8000-000000000005'))
))
FROM source_evidence;
\echo IDENTITY_APPLIED
SQL
psql -qAtXv ON_ERROR_STOP=1 -v generation="$generation" -v revision="$revision" <<'SQL'
BEGIN;
\o evidence.json
SELECT control.scratch_identity_cutover(:'generation', :revision);
\o
\! PGOPTIONS='-c lock_timeout=500ms' psql -qXv ON_ERROR_STOP=1 -c "UPDATE control.user_emails SET verified_at=now()" > fence.log 2>&1
\! psql -qXv ON_ERROR_STOP=1 -d humaux_thread_ci_candidate -f /dev/stdin < apply.sql > apply.log 2>&1
ROLLBACK;
SQL
grep -Fq 'canceling statement due to lock timeout' fence.log
grep -Fq 'IDENTITY_APPLIED' apply.log || { cat apply.log; exit 1; }
psql -qXv ON_ERROR_STOP=1 -d humaux_thread_ci_candidate <<'SQL'
DO $$
DECLARE
    uncovered_grant_state text;
BEGIN
    IF (SELECT state FROM control.workspace_memberships WHERE workspace_id='aaaaaaaa-2000-4000-8000-000000000001') IS DISTINCT FROM 'REMOVED' THEN
        RAISE EXCEPTION 'R2B revoked access resurrected';
    END IF;
    IF (SELECT state FROM control.workspace_memberships WHERE workspace_id='aaaaaaaa-2000-4000-8000-000000000002') IS DISTINCT FROM 'REMOVED' THEN
        RAISE EXCEPTION 'R2B regrant reused a captured grant';
    END IF;
    IF (SELECT state FROM control.workspace_memberships WHERE workspace_id='bbbbbbbb-2000-4000-8000-000000000002') IS DISTINCT FROM 'ACTIVE' THEN
        RAISE EXCEPTION 'R2B unrelated workspace was revoked';
    END IF;
    IF EXISTS (SELECT FROM control.user_emails WHERE user_id='eeeeeeee-0000-4000-8000-000000000005') THEN
        RAISE EXCEPTION 'R2B uncovered user mailbox was backfilled (expected absent)';
    END IF;
    SELECT state INTO uncovered_grant_state FROM control.workspace_memberships
    WHERE workspace_id='eeeeeeee-2000-4000-8000-000000000005';
    IF uncovered_grant_state IS DISTINCT FROM 'REMOVED' THEN
        RAISE EXCEPTION 'R2B uncovered user grant state: expected REMOVED, got %', uncovered_grant_state;
    END IF;
    IF (SELECT unreconciled_users FROM control.dr_identity_head WHERE singleton)
        IS DISTINCT FROM ARRAY['cccccccc-0000-4000-8000-000000000003'::uuid,
                               'dddddddd-0000-4000-8000-000000000004'::uuid,
                               'eeeeeeee-0000-4000-8000-000000000005'::uuid] THEN
        RAISE EXCEPTION 'R2B scratch hold must mark users without complete identity proof';
    END IF;
END;
$$;
SQL
if psql -qXv ON_ERROR_STOP=1 -c "SELECT control.scratch_identity_cutover('ffffffff-ffff-4fff-8fff-ffffffffffff', $revision)" > wrong.log 2>&1; then
    echo 'R2B accepted the wrong source generation'; exit 1
fi
grep -Fq 'identity journal coverage is incomplete' wrong.log
if psql -qXv ON_ERROR_STOP=1 -c "BEGIN; DELETE FROM control.dr_identity_journal WHERE record_no=$((revision+1)); SELECT control.scratch_identity_cutover('$generation', $revision);" > gap.log 2>&1; then
    echo 'R2B accepted a gap in the post-snapshot journal'; exit 1
fi
grep -Fq 'identity journal coverage is incomplete' gap.log
if psql -qXv ON_ERROR_STOP=1 -d humaux_thread_ci_candidate -c "SET ROLE role_gateway; SELECT control.scratch_apply_identity('{}')" > acl.log 2>&1; then
    echo 'R2B gateway can write cutover state'; exit 1
fi
grep -Fq 'permission denied for function scratch_apply_identity' acl.log

/test --ignored --exact scratch_login_journal_witness --nocapture
"#;

#[test]
fn scratch_identity_cutover_reconciles_mail_and_grants() {
    let binary = env!("CARGO_BIN_EXE_humaux-maintenance");
    let tests = std::env::current_exe().expect("current test executable");
    // dep: subprocess(docker) — exercise the source, candidate and actual login adapter without a network.
    let output = Command::new("docker")
        .args([
            "run",
            "--rm",
            "--network",
            "none",
            "--user",
            "postgres",
            "--mount",
        ])
        .arg(format!(
            "type=bind,source={binary},target=/maintenance,readonly"
        ))
        .arg("--mount")
        .arg(format!(
            "type=bind,source={},target=/test,readonly",
            tests.display()
        ))
        .args(["--entrypoint", "bash", PG19, "-euc", IDENTITY_CUTOVER])
        .output()
        .expect("Docker required for isolated PG19 identity cutover");
    assert!(
        output.status.success(),
        "scratch identity replay failed\n{}\n{}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr),
    );
    print!("{}", String::from_utf8_lossy(&output.stdout));
}

#[test]
#[ignore = "lane(c) scratch_identity_cutover_reconciles_mail_and_grants launches this in networkless PG19"]
fn scratch_login_journal_witness() {
    let socket = "/tmp/hxidentity";
    // dep: PostgreSQL(owner) — read the scratch outbox populated by the normal login adapter.
    let mut owner = postgres::Config::new()
        .host_path(socket)
        .user("postgres")
        .dbname("humaux_thread_ci_candidate")
        .connect(postgres::NoTls)
        .expect("scratch owner connection");
    let marker: Option<String> = owner
        .query_one(
            "SELECT shobj_description(oid, 'pg_database') FROM pg_database WHERE datname = current_database()",
            &[],
        )
        .unwrap()
        .get(0);
    assert_eq!(marker.as_deref(), Some("humaux-dr-01b-scratch"));
    let rt = tokio::runtime::Runtime::new().unwrap();
    let dsn = format!(
        "postgresql://postgres@localhost/humaux_thread_ci_candidate?host={socket}&options=-c%20role%3Drole_gateway"
    );
    // dep: PostgreSQL(role_gateway) — issue and redeem under the runtime role.
    let gateway = rt
        .block_on(RuntimeDbPool::connect(&dsn))
        .expect("scratch gateway connection");
    let auth = AuthConfig::default();
    let login = PostgresPasswordlessLogin::new(
        Arc::new(gateway),
        b"synthetic-dr-login-pepper".to_vec(),
        auth.login_challenge,
        "from@example.invalid".into(),
        "Scratch sign-in".into(),
        RecipientAllowlist::allow_all(),
        (&auth).into(),
    );
    for (mailbox, user, expected_rows) in [
        (
            "old@example.invalid",
            "aaaaaaaa-0000-4000-8000-000000000001",
            0,
        ),
        (
            "held@example.invalid",
            "cccccccc-0000-4000-8000-000000000003",
            0,
        ),
        (
            "suspended@example.invalid",
            "dddddddd-0000-4000-8000-000000000004",
            0,
        ),
        (
            "new@example.invalid",
            "aaaaaaaa-0000-4000-8000-000000000001",
            1,
        ),
        (
            "other@example.invalid",
            "bbbbbbbb-0000-4000-8000-000000000002",
            1,
        ),
    ] {
        assert_reconciled_login(&rt, &login, &mut owner, mailbox, user, expected_rows);
    }
}

fn assert_reconciled_login(
    rt: &tokio::runtime::Runtime,
    login: &PostgresPasswordlessLogin,
    owner: &mut postgres::Client,
    mailbox: &str,
    user: &str,
    expected_rows: usize,
) {
    let user_id = uuid::Uuid::parse_str(user).unwrap();
    let receipt = rt
        .block_on(login.start(mailbox))
        .expect("uniform login response");
    assert_eq!(receipt.response, LoginStartResponse::UNIFORM);
    let rows = owner
        .query(
            "SELECT payload->>'code' FROM ops.email_outbox WHERE to_email = $1",
            &[&mailbox],
        )
        .unwrap();
    assert_eq!(
        rows.len(),
        expected_rows,
        "DR-01b-2b login delivery to {mailbox}"
    );
    if expected_rows == 0 {
        assert_eq!(
            receipt.disposition,
            StartDisposition::UnknownAccount,
            "{mailbox}"
        );
        let count: i64 = owner
            .query_one(
                "SELECT count(*) FROM control.email_challenges WHERE user_id = $1",
                &[&user_id],
            )
            .unwrap()
            .get(0);
        assert_eq!(count, 0, "DR-01b-2b challenge for {mailbox}");
        assert!(
            rt.block_on(login.verify_session(mailbox, "000000"))
                .unwrap()
                .is_none(),
            "{mailbox}"
        );
    } else {
        let code: String = rows[0].get(0);
        assert_eq!(receipt.disposition, StartDisposition::Issued);
        if mailbox == "new@example.invalid" {
            for stale in ["old@example.invalid", "held@example.invalid"] {
                assert!(
                    rt.block_on(login.verify_session(stale, &code))
                        .unwrap()
                        .is_none(),
                    "DR-01b-2b replacement code redeemed for {stale}"
                );
            }
        }
        assert!(
            rt.block_on(login.verify_session(mailbox, &code))
                .unwrap()
                .is_some(),
            "{mailbox}"
        );
    }
    let count: i64 = owner
        .query_one(
            "SELECT count(*) FROM control.sessions WHERE user_id = $1",
            &[&user_id],
        )
        .unwrap()
        .get(0);
    assert_eq!(
        count,
        i64::try_from(expected_rows).unwrap(),
        "DR-01b-2b session count for {mailbox}"
    );
}
