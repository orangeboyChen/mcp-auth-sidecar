#!/usr/bin/env bash
set -euo pipefail

image=${1:?Usage: scripts/smoke-image.sh IMAGE}
root=$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)
prefix="mcp-sidecar-smoke-$$-$RANDOM"
pg="$prefix-pg"
sidecar="$prefix-sidecar"
upstream="$prefix-upstream"
fixture_dir=$(mktemp -d)
export UPSTREAM_API_KEY=synthetic-smoke-upstream-key
export OIDC_CLIENT_SECRET=synthetic-smoke-provider-secret
ready=false

cleanup() {
  status=$?
  if (( status )); then
    docker logs "$sidecar" >&2 || true
    docker logs "$upstream" >&2 || true
  fi
  docker rm -f "$upstream" "$sidecar" "$pg" >/dev/null 2>&1 || true
  docker network rm "$prefix" >/dev/null 2>&1 || true
  rm -rf -- "$fixture_dir"
}
trap cleanup EXIT
openssl req -x509 -newkey rsa:2048 -nodes -days 1 -subj /CN=127.0.0.1 \
  -addext subjectAltName=IP:127.0.0.1 \
  -keyout "$fixture_dir/key.pem" -out "$fixture_dir/cert.pem" >/dev/null 2>&1
chmod 644 "$fixture_dir/cert.pem"
build_image=$(awk '$1 == "FROM" && $2 ~ /^golang:/ { print $2; exit }' "$root/Dockerfile")
test -n "$build_image"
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

docker run -d --name "$sidecar" --network "$prefix" \
  --read-only --cap-drop ALL --security-opt no-new-privileges \
  --publish 127.0.0.1::8080 \
  --mount "type=bind,source=$fixture_dir/cert.pem,target=/smoke-cert.pem,readonly" \
  -e SSL_CERT_FILE=/smoke-cert.pem \
  -e "DATABASE_URL=postgres://postgres:smoke-fixture@$pg:5432/sidecar_smoke?sslmode=disable" \
  -e ISSUER_URL=https://smoke.example.test/auth -e RESOURCE_URL=https://smoke.example.test/mcp \
  -e OIDC_ISSUER_URL=https://127.0.0.1:3443 -e OIDC_CLIENT_ID=synthetic-smoke-client \
  -e OIDC_ALLOWED_SUBJECTS=smoke-subject -e OIDC_CLIENT_SECRET -e UPSTREAM_API_KEY \
  -e ENABLE_DCR=true "$image" >/dev/null

docker run -d --name "$upstream" --network "container:$sidecar" \
  --mount "type=bind,source=$root/scripts/smoke_fixture.go,target=/smoke_fixture.go,readonly" \
  --mount "type=bind,source=$fixture_dir,target=/fixture,readonly" \
  -e OIDC_CLIENT_SECRET -e UPSTREAM_API_KEY "$build_image" go run /smoke_fixture.go >/dev/null
ready=false
for _ in {1..90}; do
  if docker exec "$upstream" wget -Y off -q -O /dev/null http://127.0.0.1:3000/healthz; then
    ready=true
    break
  fi
  sleep 1
done
test "$ready" = true
export SMOKE_BASE_URL="http://$(docker port "$sidecar" 8080/tcp)"
export SMOKE_TOKEN_FILE="$fixture_dir/access-token"
python3 "$root/scripts/smoke_client.py"
docker stop "$pg" >/dev/null
python3 "$root/scripts/smoke_client.py" database-down
docker start "$pg" >/dev/null
python3 "$root/scripts/smoke_client.py" database-restored
