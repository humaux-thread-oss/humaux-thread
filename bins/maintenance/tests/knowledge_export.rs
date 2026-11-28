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
test ! -e "$root/output/current" && test ! -L "$root/output/current"
test -z "$(find "$root/output" -name VERIFIED)"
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
test "$(find "$root/output" -name manifest.json)" = "$manifest"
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
test "$(find "$root/output" -name manifest.json)" = "$manifest"
psql -v ON_ERROR_STOP=1 -c "COMMENT ON DATABASE humaux_thread_ci_dr01a IS NULL"
if /maintenance backup export --socket "$PGHOST" --database "$PGDATABASE" --output-root "$root/output" > "$root/guard-out" 2>&1; then
    exit 1
fi
grep -q 'explicitly marked synthetic' "$root/guard-out"
set +e
/maintenance backup publish > "$root/publish-out" 2>&1
rc=$?
set -e
test "$rc" = 3
grep -q 'B7' "$root/publish-out"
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
