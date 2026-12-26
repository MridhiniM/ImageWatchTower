#!/usr/bin/env bash
# Capture real Syft and Grype JSON for one image, as raw (git-ignored) fixtures.
# Trim them afterwards with scripts/trim_fixtures.py.
#
# Usage: scripts/capture-fixtures.sh IMAGE [PLATFORM]
#   e.g. scripts/capture-fixtures.sh nginx:1.21.6 linux/amd64
#
# Uses the normal Grype DB cache (never .frozen-db) with age validation on.
set -euo pipefail

image="${1:?usage: capture-fixtures.sh IMAGE [PLATFORM]}"
platform="${2:-linux/amd64}"

repo_root="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
tools="$repo_root/.tools/bin"
raw_dir="$repo_root/tests/fixtures/raw"
db_dir="${IMGWATCH_GRYPE_DB_DIR:-$HOME/.cache/imgwatch/grype-db}"

case "$db_dir" in
  *.frozen-db*) echo "refusing to use a frozen DB for fixtures: $db_dir" >&2; exit 1 ;;
esac

name="$(tr -c 'a-zA-Z0-9.\n' '-' <<<"$image")-$(tr '/' '-' <<<"$platform")"
mkdir -p "$raw_dir" "$db_dir"

# Clean environment: no inherited GRYPE_* / SYFT_* settings.
run() {
  env -i PATH="$PATH" HOME="$HOME" \
    SYFT_CHECK_FOR_APP_UPDATE=false GRYPE_CHECK_FOR_APP_UPDATE=false \
    GRYPE_DB_CACHE_DIR="$db_dir" GRYPE_DB_VALIDATE_AGE=true \
    GRYPE_DB_REQUIRE_UPDATE_CHECK=true GRYPE_DB_UPDATE_DOWNLOAD_TIMEOUT=30m \
    "$@"
}

echo "updating Grype DB in $db_dir" >&2
run "$tools/grype" db update >&2

echo "syft: $image ($platform)" >&2
run "$tools/syft" scan "registry:$image" --platform "$platform" -o syft-json \
  > "$raw_dir/$name.syft.json"

echo "grype: SBOM -> matches" >&2
run "$tools/grype" "sbom:$raw_dir/$name.syft.json" -o json \
  > "$raw_dir/$name.grype.json"

{
  echo "image: $image"
  echo "platform: $platform"
  echo "captured_at_utc: $(date -u +%Y-%m-%dT%H:%M:%SZ)"
  echo "syft: $("$tools/syft" version | awk '/^Version:/ {print $2}')"
  echo "grype: $("$tools/grype" version | awk '/^Version:/ {print $2}')"
  echo
  run "$tools/grype" db status
} > "$raw_dir/$name.capture.txt"

ls -lh "$raw_dir/$name".*
