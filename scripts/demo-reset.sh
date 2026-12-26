#!/usr/bin/env bash
# Drop and recreate the demo database, then apply migrations.
# It can only ever touch imgwatch_demo: the name is fixed here and the URL is checked.
set -euo pipefail

readonly DEMO_DB="imgwatch_demo"

repo_root="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$repo_root"

url="${IMGWATCH_DEMO_DATABASE_URL:?run scripts/dev-db-secret.sh and load .env (make does this)}"
if [[ "$url" != */"$DEMO_DB" ]]; then
  echo "refusing: IMGWATCH_DEMO_DATABASE_URL does not point at $DEMO_DB" >&2
  exit 1
fi

docker compose exec -T postgres psql -v ON_ERROR_STOP=1 -q -U imgwatch -d postgres \
  -c "DROP DATABASE IF EXISTS $DEMO_DB WITH (FORCE);" \
  -c "CREATE DATABASE $DEMO_DB;"
IMGWATCH_DATABASE_URL="$url" uv run --locked alembic upgrade head
echo "demo database $DEMO_DB is empty and migrated"
