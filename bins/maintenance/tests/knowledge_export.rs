//! DR-01a end-to-end validation on a fresh, networkless PostgreSQL 19 container.
#![cfg(target_os = "linux")]

use std::process::Command;

const PG19: &str =
    "postgres:19.0@sha256:bb6e70add742cd868fb62cb3b2f67d1dd2bdd2b65a521e778420748753687c60";

#[test]
fn exports_consistent_knowledge_without_publishing() {
    let binary = env!("CARGO_BIN_EXE_humaux-maintenance");
    let output = Command::new("docker")
        .args([
            "run", "--rm", "--network", "none", "--memory", "1536m", "--user", "postgres",
            "--mount", &format!("type=bind,source={binary},target=/maintenance,readonly"),
            "--entrypoint", "bash", PG19, "-euc",
            r#"
root=$(mktemp -d /tmp/dr01a.XXXXXX)
mkdir -m 700 "$root/source" "$root/output"
initdb -D "$root/data" --auth=trust --locale-provider=libc --lc-collate=en_US.utf8 --lc-ctype=en_US.utf8 >/dev/null
pg_ctl -D "$root/data" -l "$root/source.log" -o "-h '' -k $root/source" -w start >/dev/null
export PGHOST="$root/source" PGUSER=postgres
export PGDATABASE=humaux_thread_ci_dr01a
createdb "$PGDATABASE"
psql -v ON_ERROR_STOP=1 -c "COMMENT ON DATABASE humaux_thread_ci_dr01a IS 'humaux-dr-01a-synthetic'"
/maintenance migrate --dsn "host=$PGHOST user=postgres dbname=$PGDATABASE"
psql -v ON_ERROR_STOP=1 -c "INSERT INTO control.tenants(name) VALUES ('synthetic-a'), ('synthetic-b')"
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
grep -q '"control.tenants":2' "$manifest"
test "$(psql -Atc 'SELECT count(*) FROM control.tenants')" = 3
test ! -e "$root/output/current"
test -z "$(find "$root/output" -name VERIFIED)"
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
"#,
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
