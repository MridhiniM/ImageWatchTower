#!/usr/bin/env bash
# Integration tests against a throwaway Postgres (compose.test.yaml).
# Uses a named volume so kill/restart tests can prove data survived, and
# removes it afterwards with `down -v`. Never touches the dev database.
set -euo pipefail

repo_root="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$repo_root"

POSTGRES_PASSWORD="$(openssl rand -hex 16)"
export POSTGRES_PASSWORD
project="${IMGWATCH_TEST_PROJECT:-imgwatch-test}"
port="${IMGWATCH_TEST_PG_PORT:-55433}"
export IMGWATCH_TEST_PG_PORT="$port"
# `down -v` below deletes this project's volumes, so it must never be a real stack.
if [[ "$project" != *-test* ]]; then
  echo "refusing: test project name must contain '-test' (got '$project')" >&2
  exit 1
fi
compose=(docker compose -p "$project" -f compose.test.yaml)

cleanup() { "${compose[@]}" down -v --remove-orphans >/dev/null 2>&1 || true; }
trap cleanup EXIT

cleanup  # in case a previous run was interrupted
"${compose[@]}" up -d --wait --quiet-pull

export IMGWATCH_TEST_DATABASE_URL="postgresql+psycopg://imgwatch:$POSTGRES_PASSWORD@127.0.0.1:$port/imgwatch_test"
IMGWATCH_TEST_PG_CONTAINER="$("${compose[@]}" ps -q postgres)"
export IMGWATCH_TEST_PG_CONTAINER
uv run --locked pytest tests/integration "$@"
