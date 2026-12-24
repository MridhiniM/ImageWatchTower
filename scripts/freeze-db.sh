#!/usr/bin/env bash
# Save a copy of today's Grype vulnerability DB for the "Monday" demo scan
# (SPEC section 15). Run once, as early as possible. Never overwrites.
#
# Read the frozen copy later with the same Grype version:
#   GRYPE_DB_CACHE_DIR=.frozen-db GRYPE_DB_AUTO_UPDATE=false \
#   GRYPE_DB_VALIDATE_AGE=false grype ...
# The relaxed age check is for the frozen copy only, never for normal scans.
set -euo pipefail

repo_root="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
frozen_dir="$repo_root/.frozen-db"
grype="${GRYPE:-$repo_root/.tools/bin/grype}"

if [[ -e "$frozen_dir" ]]; then
  echo "refusing to overwrite existing $frozen_dir" >&2
  exit 1
fi
if [[ ! -x "$grype" ]]; then
  echo "grype not found at $grype; run scripts/install-tools.sh" >&2
  exit 1
fi

sha256_of() {
  if command -v sha256sum >/dev/null; then
    sha256sum "$1" | cut -d' ' -f1
  else
    shasum -a 256 "$1" | cut -d' ' -f1
  fi
}

# If anything below fails, remove the partial copy so a rerun can start clean.
# Safe: we refused above if the directory already existed, so this run created it.
cleanup_on_failure() {
  local rc=$?
  if [[ $rc -ne 0 ]]; then
    rm -rf "$frozen_dir"
  fi
}

mkdir "$frozen_dir"
trap cleanup_on_failure EXIT

export GRYPE_DB_CACHE_DIR="$frozen_dir"
"$grype" db update
status="$("$grype" db status)"

{
  echo "Frozen Grype vulnerability DB (SPEC section 15)"
  echo "frozen_at_utc: $(date -u +%Y-%m-%dT%H:%M:%SZ)"
  echo "grype_binary_sha256: $(sha256_of "$grype")"
  echo "db_size: $(du -sh "$frozen_dir" | cut -f1)"
  echo
  echo "## grype version"
  "$grype" version
  echo
  echo "## grype db status"
  echo "$status"
} > "$frozen_dir/FROZEN.txt"

cat "$frozen_dir/FROZEN.txt"
