//! `maintenance::tests::knowledge_export` — validate a logical export with a fresh, networkless PG19 fixture.
//! Depends-on: crates=[]; services=[PostgreSQL(owner) r=[control.tenants, private.conversations, private.messages]
//!   w=[control.tenants, private.conversations, private.messages], subprocess(docker)];
//!   env=[CARGO_BIN_EXE_humaux-maintenance]; modules=[]
//! Called-by: [cargo-test]
//! Invariants: [the test uses only synthetic data and an ephemeral networkless container]
//! Spec: ADR-0121 D-B, D-F
#![cfg(target_os = "linux")]

use std::process::Command;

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
real_restore=$(command -v pg_restore)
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
    assert!(
        output.status.success(),
        "isolated export failed\n{}\n{}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr),
    );
}
