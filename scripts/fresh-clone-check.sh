#!/usr/bin/env bash
# Prove a branch works from a fresh clone (CLAUDE.md: before every pull request).
# The clone gets its own Docker project name, ports and image tag, so it never
# shares containers, volumes or images with the main "imgwatch" stack.
#
#   scripts/fresh-clone-check.sh [BRANCH] [PARENT_DIR]   clone, check, start the stack
#   scripts/fresh-clone-check.sh --down CLONE_DIR         remove only that clone's stack
set -euo pipefail

repo_root="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"

guard_project() {
  # down -v deletes volumes: only ever for a fresh-clone project.
  if [[ "$1" != imgwatch-fresh-* ]]; then
    echo "refusing: '$1' is not a fresh-clone project (imgwatch-fresh-*)" >&2
    exit 1
  fi
}

if [[ "${1:-}" == "--down" ]]; then
  clone="${2:?usage: fresh-clone-check.sh --down CLONE_DIR}"
  # shellcheck source=/dev/null
  source "$clone/.fresh-clone.env"
  guard_project "$COMPOSE_PROJECT_NAME"
  (cd "$clone" && docker compose --profile registry down -v --remove-orphans)
  docker image rm -f "imgwatch-api:$IMGWATCH_IMAGE_TAG" "imgwatch-scanner:$IMGWATCH_IMAGE_TAG" \
    "imgwatch-api:$IMGWATCH_IMAGE_TAG-amd64" "imgwatch-scanner:$IMGWATCH_IMAGE_TAG-amd64" \
    >/dev/null 2>&1 || true
  echo "removed $COMPOSE_PROJECT_NAME (containers, volumes, images tagged $IMGWATCH_IMAGE_TAG)"
  exit 0
fi

branch="${1:-$(git -C "$repo_root" branch --show-current)}"
parent="${2:-${TMPDIR:-/tmp}}"
work="$(mktemp -d "$parent/imgwatch-fresh.XXXXXX")"
suffix="$(basename "$work" | cut -d. -f2 | tr '[:upper:]' '[:lower:]' | tr -cd 'a-z0-9')"
clone="$work/repo"

export COMPOSE_PROJECT_NAME="imgwatch-fresh-$suffix"
export IMGWATCH_TEST_PROJECT="imgwatch-fresh-$suffix-test"
export IMGWATCH_IMAGE_TAG="fresh-$suffix"
export IMGWATCH_PG_PORT="${FRESH_PG_PORT:-56432}"
export IMGWATCH_API_PORT="${FRESH_API_PORT:-8100}"
export IMGWATCH_REGISTRY_PORT="${FRESH_REGISTRY_PORT:-5101}"
export IMGWATCH_TEST_PG_PORT="${FRESH_TEST_PG_PORT:-56433}"
guard_project "$COMPOSE_PROJECT_NAME"

for port in "$IMGWATCH_PG_PORT" "$IMGWATCH_API_PORT" "$IMGWATCH_REGISTRY_PORT" "$IMGWATCH_TEST_PG_PORT"; do
  if lsof -nP -iTCP:"$port" -sTCP:LISTEN >/dev/null 2>&1; then
    echo "port $port is in use; set FRESH_*_PORT to free ports" >&2
    exit 1
  fi
done

# Clones the committed branch only: uncommitted or git-ignored files cannot leak in.
git clone --quiet --branch "$branch" "$repo_root" "$clone"
cd "$clone"
cat > .fresh-clone.env <<EOF
export COMPOSE_PROJECT_NAME=$COMPOSE_PROJECT_NAME
export IMGWATCH_TEST_PROJECT=$IMGWATCH_TEST_PROJECT
export IMGWATCH_IMAGE_TAG=$IMGWATCH_IMAGE_TAG
export IMGWATCH_PG_PORT=$IMGWATCH_PG_PORT
export IMGWATCH_API_PORT=$IMGWATCH_API_PORT
export IMGWATCH_REGISTRY_PORT=$IMGWATCH_REGISTRY_PORT
export IMGWATCH_TEST_PG_PORT=$IMGWATCH_TEST_PG_PORT
EOF

echo "== fresh clone of $branch at $(git log --oneline -1) in $clone"
echo "== project $COMPOSE_PROJECT_NAME, ports pg=$IMGWATCH_PG_PORT api=$IMGWATCH_API_PORT registry=$IMGWATCH_REGISTRY_PORT"
scripts/dev-db-secret.sh
echo "== make tools";            make tools
echo "== make check";            make check
echo "== make test-integration"; make test-integration
echo "== docker compose up";     docker compose up -d --build --wait
docker compose ps --format '{{.Service}}\t{{.Status}}\t{{.Ports}}'
echo "== /healthz: $(curl -fsS "http://127.0.0.1:$IMGWATCH_API_PORT/healthz")"
echo "== /readyz:  $(curl -fsS "http://127.0.0.1:$IMGWATCH_API_PORT/readyz")"
echo
echo "Fresh clone is up: http://127.0.0.1:$IMGWATCH_API_PORT"
echo "Continue there with: cd $clone && source .fresh-clone.env"
echo "Remove it with:      scripts/fresh-clone-check.sh --down $clone"
