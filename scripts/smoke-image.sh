#!/usr/bin/env bash
set -euo pipefail

image=${1:?Usage: scripts/smoke-image.sh IMAGE}
root=$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)
prefix="mcp-sidecar-smoke-$$-$RANDOM"
pg="$prefix-pg"
sidecar="$prefix-sidecar"
upstream="$prefix-upstream"
export SMOKE_STATIC_TOKEN=synthetic-smoke-static-token-0000000001
export SMOKE_ADMIN_PASSWORD=synthetic-smoke-password
ready=false

cleanup() {
  status=$?
  if (( status )); then
    docker logs "$sidecar" >&2 || true
    docker logs "$upstream" >&2 || true
  fi
  docker rm -f "$upstream" "$sidecar" "$pg" >/dev/null 2>&1 || true
  docker network rm "$prefix" >/dev/null 2>&1 || true
}
trap cleanup EXIT
docker network create "$prefix" >/dev/null
docker run -d --name "$pg" --network "$prefix" \
  -e POSTGRES_PASSWORD=smoke-fixture -e POSTGRES_DB=sidecar_smoke postgres:17-alpine >/dev/null
for _ in {1..45}; do
  if docker exec "$pg" pg_isready -h 127.0.0.1 -U postgres -d sidecar_smoke >/dev/null 2>&1; then
    ready=true
    break
  fi
  sleep 1
done
test "$ready" = true

ADMIN_PASSWORD_HASH=$(printf '%s\n' "$SMOKE_ADMIN_PASSWORD" |
  docker run --rm -i --network none --read-only "$image" hash-password)
export ADMIN_PASSWORD_HASH
export STATIC_BEARER_TOKEN=$SMOKE_STATIC_TOKEN
docker run -d --name "$sidecar" --network "$prefix" \
  --read-only --cap-drop ALL --security-opt no-new-privileges \
  --publish 127.0.0.1::8080 \
  -e "DATABASE_URL=postgres://postgres:smoke-fixture@$pg:5432/sidecar_smoke?sslmode=disable" \
  -e ISSUER_URL=https://smoke.example.test/auth -e RESOURCE_URL=https://smoke.example.test/mcp \
  -e ADMIN_PASSWORD_HASH -e STATIC_BEARER_TOKEN "$image" >/dev/null

docker run -d --name "$upstream" --network "container:$sidecar" \
  --mount "type=bind,source=$root/scripts/smoke_fixture.py,target=/smoke_fixture.py,readonly" \
  python:3.13-alpine python /smoke_fixture.py >/dev/null
export SMOKE_BASE_URL="http://$(docker port "$sidecar" 8080/tcp)"
python3 "$root/scripts/smoke_client.py"
docker stop "$pg" >/dev/null
python3 "$root/scripts/smoke_client.py" database-down
docker start "$pg" >/dev/null
python3 "$root/scripts/smoke_client.py" database-restored
