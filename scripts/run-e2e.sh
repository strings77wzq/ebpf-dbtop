#!/usr/bin/env bash
set -euo pipefail

# Real Linux kernel + Docker MySQL 8.0 & PostgreSQL 16 E2E gate.
# Run as your normal user (builds with your Go toolchain/modcache, then uses sudo only for Docker + eBPF):
#   ./scripts/run-e2e.sh
# Uses --network host so MySQL 8.0 & Postgres 16 bind directly on 127.0.0.1 (works seamlessly on
# both native Linux and WSL2 mirrored networking, and proves client-side dport filtering avoids
# server-side duplicate capture even when client & DB share the host network namespace).
# Optional port overrides if 3306/5432 are already occupied:
#   MYSQL_PORT=13306 PG_PORT=15432 ./scripts/run-e2e.sh

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$ROOT_DIR"

MYSQL_PORT="${MYSQL_PORT:-3306}"
PG_PORT="${PG_PORT:-5432}"
MYSQL_CTR="ebpf-dbtop-e2e-mysql"
PG_CTR="ebpf-dbtop-e2e-pg"
E2E_BIN="$(mktemp /tmp/ebpf-dbtop-e2e.XXXXXX.test)"

GO_BIN="${GO:-$(command -v go || true)}"
if [ -z "$GO_BIN" ]; then
  echo "error: go not found in PATH (run ./scripts/run-e2e.sh as your normal user or pass GO=/path/to/go)" >&2
  exit 1
fi

SUDO=""
if [ "$(id -u)" -ne 0 ]; then
  SUDO="sudo"
fi

cleanup() {
  local rc=$?
  if [ "$rc" -ne 0 ]; then
    echo "=== E2E FAILED (exit=$rc): recent MySQL container logs ===" >&2
    $SUDO docker logs "$MYSQL_CTR" 2>&1 | tail -n 20 >&2 || true
    echo "=== recent Postgres container logs ===" >&2
    $SUDO docker logs "$PG_CTR" 2>&1 | tail -n 20 >&2 || true
  fi
  rm -f "$E2E_BIN" >/dev/null 2>&1 || true
  $SUDO docker rm -f "$MYSQL_CTR" "$PG_CTR" >/dev/null 2>&1 || true
}
trap cleanup EXIT INT TERM

echo "==> [1/4] Building ebpf-dbtop and pre-compiling E2E test binary (using local Go modcache)"
"$GO_BIN" build -o "$ROOT_DIR/ebpf-dbtop" ./cmd/ebpf-dbtop
"$GO_BIN" test -tags=e2e -c -o "$E2E_BIN" ./e2e/...

echo "==> [2/4] Starting real Docker MySQL 8.0 (127.0.0.1:${MYSQL_PORT}) and PostgreSQL 16 (127.0.0.1:${PG_PORT}) [--network host]"
$SUDO docker rm -f "$MYSQL_CTR" "$PG_CTR" >/dev/null 2>&1 || true

$SUDO docker run -d --name "$MYSQL_CTR" --network host \
  -e MYSQL_ROOT_PASSWORD=dbtoppass \
  -e MYSQL_DATABASE=dbtop \
  mysql:8.0 --port="${MYSQL_PORT}" --mysqlx=0 >/dev/null

$SUDO docker run -d --name "$PG_CTR" --network host \
  -e POSTGRES_PASSWORD=dbtoppass \
  -e POSTGRES_DB=dbtop \
  postgres:16-alpine -p "${PG_PORT}" >/dev/null

echo "==> [3/4] Waiting for MySQL 8.0 and PostgreSQL 16 readiness"
for i in $(seq 1 90); do
  if $SUDO docker exec "$MYSQL_CTR" mysql -h 127.0.0.1 -P "${MYSQL_PORT}" -uroot -pdbtoppass -e "SELECT 1" dbtop >/dev/null 2>&1; then
    break
  fi
  if [ "$i" -eq 90 ]; then
    echo "error: MySQL 8.0 did not become ready in time" >&2
    exit 1
  fi
  sleep 1
done

for i in $(seq 1 60); do
  if $SUDO docker exec "$PG_CTR" pg_isready -h 127.0.0.1 -p "${PG_PORT}" -U postgres -d dbtop >/dev/null 2>&1; then
    break
  fi
  if [ "$i" -eq 60 ]; then
    echo "error: PostgreSQL 16 did not become ready in time" >&2
    exit 1
  fi
  sleep 1
done

echo "==> [4/4] Running real kernel E2E test suite (-tags=e2e)"
$SUDO env \
  E2E_BINARY="$ROOT_DIR/ebpf-dbtop" \
  E2E_MYSQL_ADDR="127.0.0.1:${MYSQL_PORT}" \
  E2E_PG_ADDR="127.0.0.1:${PG_PORT}" \
  "$E2E_BIN" -test.v
