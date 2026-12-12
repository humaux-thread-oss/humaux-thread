#!/usr/bin/env bash
set -euo pipefail

[[ "${GITHUB_ACTIONS:-}" == true && "$(uname -m)" == aarch64 ]]
cd "$(dirname "$0")/../.."
out=$1
mkdir -p "$out"
out=$(cd "$out" && pwd -P)
stage=$(mktemp -d "$RUNNER_TEMP/host-e2e-build.XXXXXXXX")
trap 'rm -rf -- "$stage"' EXIT
sha=$(git rev-parse HEAD)
time=$(git show -s --format=%cI HEAD)
builder=$(sed -n 's/.*1\.100\.0) BUILDER=\([^ ]*\) .*/\1/p' deploy/release/build.sh)
test "$(sed -n 's/^channel = "\([^"]*\)"$/\1/p' rust-toolchain.toml)" = 1.100.0
git archive --output="$stage/source.tar" "$sha" -- \
  Cargo.toml Cargo.lock rust-toolchain.toml .cargo crates bins xtask migrations contracts config \
  docs/architecture docs/decisions/columns.md deploy/images deploy/env/example
mkdir "$stage/source" "$stage/bin" "$stage/target"
tar -xf "$stage/source.tar" -C "$stage/source"

docker run --rm --platform linux/arm64 --memory 12g --memory-swap 12g --cpus 4 \
  --user "$(id -u):$(id -g)" -e RUSTUP_TOOLCHAIN=1.100.0 \
  -e HUMAUX_BUILD_GIT_SHA="$sha" -e HUMAUX_BUILD_TIME="$time" -e CARGO_HOME=/tmp/cargo \
  -v "$stage/source:/src:ro" -v "$stage/target:/target" -v "$stage/bin:/out" -w /src \
  "$builder" sh -ec 'cargo build --release --locked --jobs 2 --target-dir /target \
    -p humaux-gateway -p humaux-private-worker -p xtask
    cp /target/release/humaux-gateway /target/release/humaux-private-worker /target/release/xtask /out/
    cargo build --release --locked --jobs 2 --target-dir /target \
      -p humaux-gateway --features host-e2e-lookup
    cp /target/release/humaux-gateway /out/humaux-gateway-lookup-witness'

for binary in "$stage/bin/"*; do
  test "$(od -An -tx1 -j18 -N2 "$binary" | tr -d ' \n')" = b700
  strip --strip-debug "$binary"
done
tar -czf "$out/bin.tar.gz" -C "$stage" bin
(cd "$out" && sha256sum bin.tar.gz > bin.tar.gz.sha256)
printf '%s\n' "$sha" > "$out/SOURCE_SHA"
printf '%s/%s/actions/runs/%s/attempts/%s\n' "$GITHUB_SERVER_URL" "$GITHUB_REPOSITORY" \
  "$GITHUB_RUN_ID" "$GITHUB_RUN_ATTEMPT" > "$out/BUILD_RUN"
