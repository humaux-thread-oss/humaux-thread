#!/usr/bin/env bash
set -euo pipefail
umask 077
cd "$(dirname "$0")/../.."

fail() { printf '%s\n' "$*" >&2; exit 1; }
case "$(uname -s)" in
  Darwin) parent=/Volumes/data ;;
  Linux) [[ "${GITHUB_ACTIONS:-}" == true ]] || fail 'Use the Apple silicon host or Actions runner'
         parent="${RUNNER_TEMP:?}" ;;
  *) fail 'Unsupported host' ;;
esac
parent=$(cd "$parent" && pwd -P)
mode=${1:-}
if [[ "$mode" == init && $# == 1 ]]; then
  root=$(mktemp -d "$parent/host-e2e.XXXXXXXX")
  mkdir "$root"/{pg,qdrant,artifact,evidence}
  # PG19 only chowns PGDATA inside the mount before dropping root.
  chmod 0755 "$root/pg"
  printf '%s\n' "$root" > "$root/.host-e2e"
  python3 -c 'import secrets; [print(f"{key}={secrets.token_hex(32)}") for key in (
    "RIG_PG_PASSWORD", "RIG_PEPPER", "RIG_TOKEN_KEY", "RIG_AUTH_KEY", "RIG_CODE_PEPPER")]' > "$root/rig.env"
  printf '%s\n' "$root"
  exit
fi
usage='usage: rig.sh init | up ROOT [--startup-fixture|--lookup-witness] | {smoke,code,lookup-receipts,down,clean} ROOT | crypto ROOT {test-sign,verify}'
startup_fixture=false
lookup_witness=false
if [[ "$mode" == crypto ]]; then
  [[ $# == 3 && ( "$3" == test-sign || "$3" == verify ) ]] || fail "$usage"
elif [[ "$mode" == up && $# == 3 && ( "$3" == --startup-fixture || "$3" == --lookup-witness ) ]]; then
  startup_fixture=true
  if [[ "$3" == --lookup-witness ]]; then lookup_witness=true; fi
else
  [[ $# == 2 ]] || fail "$usage"
fi
[[ -d "$2" && ! -L "$2" ]] || fail 'Invalid rig directory'
root=$(cd "$2" && pwd -P)
name=${root##*/}
[[ ${root%/*} == "$parent" && "$name" =~ ^host-e2e\.[[:alnum:]]{8}$ \
   && -O "$root" && -f "$root/.host-e2e" && "$(cat "$root/.host-e2e")" == "$root" ]] ||
  fail 'Refusing a directory outside this rig'
for dir in pg qdrant artifact evidence; do
  [[ -d "$root/$dir" && ! -L "$root/$dir" ]] || fail "Invalid rig directory: $dir"
done

[[ -z "${DOCKER_HOST:-}" ]] || fail 'Unset DOCKER_HOST and select a local Docker context'
engine=(docker --context "$(docker context show)")
endpoint=$("${engine[@]}" context inspect --format '{{.Endpoints.docker.Host}}')
[[ "$endpoint" == unix:///* ]] || fail 'A local Docker socket is required'
envfile="$root/rig.env"
export RIG_ROOT="$root"
export RIG_GATEWAY_IP=127.0.0.1
compose_files=(-f deploy/host-e2e/compose.yml)
if [[ "$startup_fixture" == true || -d "$root/startup-fixture" ]]; then
  compose_files+=(-f deploy/host-e2e/startup-fixture.compose.yml)
fi
if [[ "$lookup_witness" == true || -f "$root/lookup-witness" ]]; then
  overlay="$root/lookup-witness.compose.yml"
  [[ ! -L "$overlay" ]] || fail 'Invalid lookup witness overlay'
  cat > "$overlay" <<'YAML'
services:
  gateway:
    tmpfs:
      - /lookup-witness:uid=10101,gid=10101,mode=0700
YAML
  compose_files+=(-f "$overlay")
fi
compose() {
  env -u RIG_PG_PASSWORD -u RIG_PEPPER -u RIG_TOKEN_KEY -u RIG_AUTH_KEY -u RIG_CODE_PEPPER \
    -u RIG_DOMAIN "${engine[@]}" compose --env-file "$envfile" \
    -p "$(printf '%s' "$name" | tr '[:upper:].' '[:lower:]-')" "${compose_files[@]}" "$@"
}
query() {
  compose exec -T postgres psql -U postgres -d humaux_thread_host_e2e -XAt -v ON_ERROR_STOP=1 -c "$1"
}
uuid() { [[ "$1" =~ ^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$ ]]; }

case "$mode" in
  up)
    [[ "$startup_fixture" == true || ! -d "$root/startup-fixture" ]] || fail 'Use --startup-fixture for this rig'
    [[ ! -e "$root/lookup-witness" || "$lookup_witness" == true ]] || fail 'Use --lookup-witness for this rig'
    if [[ "$lookup_witness" == true ]]; then
      [[ -e "$root/lookup-witness" || ! -e "$root/seed.started" ]] || fail 'Use a fresh rig for lookup'
      python3 -c 'import socket; s = socket.socket(); s.bind(("127.0.0.1", 18171))'
      touch "$root/lookup-witness"
    fi
    test "$("${engine[@]}" info --format '{{.Architecture}}')" = aarch64
    sha=$(git rev-parse HEAD)
    [[ "$(cat "$root/artifact/SOURCE_SHA")" == "$sha" ]] || fail 'Artifact SHA differs from checkout HEAD'
    archive="$root/artifact/bin.tar.gz"
    read -r expected archived_name < "$root/artifact/bin.tar.gz.sha256"
    actual=$(shasum -a 256 "$archive" | cut -d ' ' -f1)
    [[ "$archived_name" == bin.tar.gz && "$actual" == "$expected" ]] || fail 'Artifact checksum differs'
    [[ ! -L "$root/bin" ]] || fail 'Invalid binary directory'
    mkdir -p "$root/bin"
    for binary in humaux-gateway humaux-private-worker xtask; do
      file=$(mktemp "$root/bin/.binary.XXXXXXXX")
      archived_binary=$binary
      if [[ "$lookup_witness" == true && "$binary" == humaux-gateway ]]; then
        archived_binary=humaux-gateway-lookup-witness
      fi
      tar -xOzf "$archive" "bin/$archived_binary" > "$file"
      [[ "$(od -An -tx1 -j18 -N2 "$file" | tr -d ' \n')" == b700 ]] || fail "Invalid ARM64 binary: $binary"
      chmod 0755 "$file"
      [[ ! -d "$root/bin/$binary" ]] || fail "Invalid binary path: $binary"
      mv -f "$file" "$root/bin/$binary"
    done

    if ! compose up --wait --wait-timeout 75 postgres; then
      compose logs --no-color --tail 20 postgres >&2
      fail 'Synthetic PostgreSQL failed before joining its network namespace'
    fi
    compose up --wait --wait-timeout 75 qdrant
    if [[ ! -f "$root/workspace" ]]; then
      [[ ! -e "$root/seed.started" ]] || fail 'Interrupted seed. Use a fresh rig directory'
      touch "$root/seed.started"
      compose run --rm -T tool migrate --migrations-dir /migrations --dev-placeholder-roles
      seed=$(compose run --rm -T tool e2e-seed --no-lane \
        --pepper-hex-env HUMAUX_GATEWAY_CREDENTIAL_PEPPER_HEX --scopes memory:write,context:read \
        --processor-id 87ee52db-a623-4a61-8826-e8539ddf7c2b --collection host_e2e --dimension 1024 \
        --embedding-provider dashscope --embedding-region cn-beijing)
      user=$(printf '%s\n' "$seed" | sed -n 's/^user_id: //p')
      domain=$(printf '%s\n' "$seed" | sed -n 's/^reasoning_domain_id: //p')
      workspace=$(printf '%s\n' "$seed" | sed -n 's/^workspace_id: //p')
      unset seed
      uuid "$user" && uuid "$domain" && uuid "$workspace" || fail 'Unexpected seed IDs'
      query "INSERT INTO control.user_emails(user_id,original_email,canonical_email)
        VALUES ('$user','host-e2e@example.test','host-e2e@example.test')"
      printf '%s\n' "$user" > "$root/user"
      printf 'RIG_DOMAIN=%s\n' "$domain" >> "$envfile"
      printf '%s\n' "$workspace" > "$root/workspace"
    fi
    if [[ "$startup_fixture" == true ]]; then
      fixture="$root/startup-fixture"
      if [[ ! -f "$fixture/seed.json" ]]; then
        [[ ! -e "$fixture" ]] || fail 'Interrupted startup fixture seed. Use a fresh rig directory'
        mkdir -m 0755 "$fixture"
        workspace=$(cat "$root/workspace")
        domain=$(sed -n 's/^RIG_DOMAIN=//p' "$envfile")
        uuid "$workspace" && uuid "$domain" || fail 'Unexpected startup fixture IDs'
        compose exec -T postgres psql -U postgres -d humaux_thread_host_e2e -XqAt -v ON_ERROR_STOP=1 \
          -v workspace="$workspace" -v reasoning_domain="$domain" -v lookup="$lookup_witness" \
          < deploy/host-e2e/startup-fixture.sql > "$root/startup-seed.json"
        chmod 0444 "$root/startup-seed.json"
        mv "$root/startup-seed.json" "$fixture/seed.json"
      fi
      [[ ! -L "$fixture" && ! -L "$fixture/seed.json" ]] || fail 'Invalid startup fixture directory'
      compose up --wait --wait-timeout 35 startup-fixture
      if [[ "$lookup_witness" == true && ! -f "$fixture/sparse-coverage.json" ]]; then
        sparse_count=$(compose exec -T startup-fixture python -B - --seed-sparse \
          < deploy/host-e2e/lookup_witness.py)
        [[ "$sparse_count" == 2 ]] || fail 'Expected both fixture points to have BM25 vectors'
        compose exec -T postgres psql -U postgres -d humaux_thread_host_e2e -XqAt -v ON_ERROR_STOP=1 \
          -v workspace="$(cat "$root/workspace")" -v finish_sparse=1 -v sparse_count="$sparse_count" \
          < deploy/host-e2e/startup-fixture.sql > "$root/sparse-coverage.json"
        mv "$root/sparse-coverage.json" "$fixture/sparse-coverage.json"
      fi
    fi
    pg=$(compose ps -q postgres)
    ip=$("${engine[@]}" inspect --format '{{range .NetworkSettings.Networks}}{{.IPAddress}}{{end}}' "$pg")
    [[ "$ip" =~ ^[0-9]+\.[0-9]+\.[0-9]+\.[0-9]+$ ]] || fail 'Missing isolated network address'
    export RIG_GATEWAY_IP="$ip"
    compose up --wait --wait-timeout 50 private-worker gateway
    curl --noproxy '*' --retry 10 --retry-connrefused --max-time 2 -fsS http://127.0.0.1:18171/livez
    for binary in humaux-private-worker humaux-gateway; do
      service=${binary#humaux-}
      compose exec -T "$service" "/opt/host-e2e/$binary" --version | grep -F "git_sha=$sha"
    done
    ;;
  smoke)
    reference=tests/clients/reference
    mkdir -p "$root/reference" "$root/npm-home"
    cp "$reference"/{package.json,package-lock.json,client.mjs} "$root/reference/"
    env -i PATH="$PATH" HOME="$root/npm-home" npm ci --prefix "$root/reference" \
      --registry https://registry.npmjs.org --userconfig /dev/null --globalconfig "$root/npm-home/npmrc" \
      --ignore-scripts --no-audit --no-fund >&2
    python3 -B deploy/host-e2e/smoke.py "$root" | tee "$root/evidence/reference.json"
    ;;
  code)
    user=$(cat "$root/user")
    uuid "$user" || fail 'Invalid synthetic user ID'
    query "SELECT payload->>'code' FROM ops.email_outbox WHERE user_id='$user'
      ORDER BY created_at DESC LIMIT 1"
    ;;
  lookup-receipts)
    [[ -f "$root/lookup-witness" ]] || fail 'Requires the lookup witness rig'
    gateway=$(compose ps -q gateway)
    [[ "$gateway" =~ ^[0-9a-f]{12,64}$ ]] || fail 'Lookup gateway is unavailable'
    fixture=$(compose ps -q startup-fixture)
    [[ "$fixture" =~ ^[0-9a-f]{12,64}$ ]] || fail 'Lookup fixture is unavailable'
    reader=$("${engine[@]}" inspect --format '{{.Image}}' "$fixture")
    [[ "$reader" =~ ^sha256:[0-9a-f]{64}$ ]] || fail 'Lookup receipt reader image is unavailable'
    # Docker cp cannot export tmpfs. The Gateway UID can read its mounted receipts via /proc.
    "${engine[@]}" run --rm --pull=never --read-only --network none --pid "container:$gateway" \
      --user 10101:10101 --cap-drop ALL --security-opt no-new-privileges=true -i "$reader" python -B - <<'PY'
import json
from pathlib import Path
import stat
from uuid import UUID

for path in sorted(Path("/proc/1/root/lookup-witness").iterdir()):
    if path.suffix != ".json" or str(UUID(path.stem)) != path.stem or not stat.S_ISREG(path.lstat().st_mode):
        raise ValueError("Unexpected lookup receipt file")
    receipt = json.loads(path.read_bytes())
    if receipt["request_id"] != path.stem:
        raise ValueError("Lookup receipt identifier differs")
    print(json.dumps(receipt))
PY
    ;;
  crypto) compose run --rm -T --no-deps tool startup-adapter-crypto "$3" ;;
  down) compose down ;;
  clean)
    compose down --volumes
    rm -rf -- "$root"
    ;;
  *) fail "$usage" ;;
esac
