//! `maintenance::tests::knowledge_export` — validate a logical export with a fresh, networkless PG19 fixture.
//! Depends-on: crates=[uuid]; services=[PostgreSQL(owner) r=[control.sessions, control.tenants, private.conversations, private.messages]
//!   w=[control.tenants, control.api_keys, control.credential_pepper_state, private.conversations, private.messages] x=[control.import_scratch_credential_projection], subprocess(docker)];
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
psql -v ON_ERROR_STOP=1 -c "COMMENT ON DATABASE humaux_thread_ci_dr01b IS 'humaux-dr-01a-synthetic'"
/maintenance migrate --dev-placeholder-roles --dsn "host=$PGHOST user=postgres dbname=$PGDATABASE"
psql -v ON_ERROR_STOP=1 <<'SQL'
WITH tenants AS (
    INSERT INTO control.tenants(name) VALUES ('synthetic-a'), ('synthetic-b') RETURNING tenant_id, name
)
INSERT INTO control.api_keys(tenant_id, prefix, key_hash, authorization_version, tenant_security_epoch, status)
SELECT tenant_id, name || '-verifier-witness', decode(repeat('af',32), 'hex'), 1, 0, 'ACTIVE'
FROM tenants;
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
        psql -v ON_ERROR_STOP=1 -c "UPDATE control.api_keys SET status='REVOKED' WHERE prefix='synthetic-a-verifier-witness'" >&2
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
verify | grep -q 'RESTRICTED_SCRATCH_CHECKED'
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
"#;

#[test]
fn restricted_credentials_are_sealed_and_checked_in_separate_identities() {
    let binary = env!("CARGO_BIN_EXE_humaux-maintenance");
    let stage = std::env::temp_dir().join(format!("humaux-dr01b-{}", uuid::Uuid::new_v4()));
    std::fs::create_dir(&stage).expect("create disposable handoff directory");
    // dep: subprocess(docker) — source, custody, C7 reader and DR run as distinct Unix identities.
    let output = Command::new("docker")
        .args([
            "run",
            "--rm",
            "--network",
            "none",
            "--memory",
            "1536m",
            "--user",
            "root",
            "--mount",
            &format!("type=bind,source={binary},target=/maintenance,readonly"),
            "--mount",
            &format!(
                "type=bind,source={},target=/r82-admin/stage",
                stage.display()
            ),
            "--mount",
            &format!(
                "type=bind,source={},target=/r82-read/stage,readonly",
                stage.display()
            ),
            "--entrypoint",
            "bash",
            PG19,
            "-euc",
            RESTRICTED,
        ])
        .output();
    std::fs::remove_dir_all(&stage).expect("clean disposable handoff directory");
    let output = output.expect("Docker required for isolated PG19 restricted validation");
    assert!(
        output.status.success(),
        "isolated restricted rehearsal failed\n{}\n{}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr),
    );
    print!("{}", String::from_utf8_lossy(&output.stdout));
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
    assert!(
        output.status.success(),
        "isolated export failed\n{}\n{}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr),
    );
}
