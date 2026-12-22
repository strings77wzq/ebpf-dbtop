#!/usr/bin/env bash
set -euo pipefail

# Each demo client uses its own container's loopback interface. No DB ports
# are published. Run ebpf-dbtop on the Linux host running the Docker daemon.
DURATION="${DEMO_SECONDS:-30}"
PG_NAME="${DEMO_PG_NAME:-demo-pg-$$}"
MYSQL_NAME="${DEMO_MYSQL_NAME:-demo-mysql-$$}"
DOCKER=(docker)
if [ "$(id -u)" -ne 0 ] && ! docker info >/dev/null 2>&1; then
  DOCKER=(sudo docker)
fi

PG_CTR=""
MYSQL_CTR=""
cleanup() {
  # Only remove containers created by this invocation, including their anonymous volumes.
  for id in "$MYSQL_CTR" "$PG_CTR"; do
    if [ -n "$id" ]; then
      "${DOCKER[@]}" rm -fv "$id" >/dev/null
    fi
  done
}
trap cleanup EXIT
trap 'exit 130' INT
trap 'exit 143' TERM

echo "==> Starting isolated Postgres 16 and MySQL 8.0 demo containers..."
PG_CTR=$("${DOCKER[@]}" run -d --name "$PG_NAME" --network none \
  -e POSTGRES_PASSWORD=dbtoppass -e POSTGRES_DB=dbtop postgres:16-alpine)
MYSQL_CTR=$("${DOCKER[@]}" run -d --name "$MYSQL_NAME" --network none \
  -e MYSQL_ROOT_PASSWORD=dbtoppass -e MYSQL_DATABASE=dbtop mysql:8.0 --mysqlx=0)

wait_for_db() {
  local id=$1 deadline=$((SECONDS + 90))
  shift
  until "${DOCKER[@]}" exec "$id" "$@" >/dev/null 2>&1; do
    if (( SECONDS >= deadline )) || [ "$("${DOCKER[@]}" inspect -f '{{.State.Running}}' "$id")" != true ]; then
      echo "Database failed to become ready. Check the container logs below." >&2
      "${DOCKER[@]}" logs --tail 15 "$id" >&2
      return 1
    fi
    sleep 1
  done
}

echo "==> Waiting for DB readiness..."
wait_for_db "$PG_CTR" pg_isready -h 127.0.0.1 -p 5432 -U postgres -d dbtop
wait_for_db "$MYSQL_CTR" mysql --ssl-mode=DISABLED --get-server-public-key -h 127.0.0.1 -uroot -pdbtoppass -e "SELECT 1" dbtop

echo "==> Ready! Run sudo ./ebpf-dbtop on the host. Generating plaintext traffic for ${DURATION}s..."
echo "==> Expect slow queries, errors, and N+1 bursts on both engines."
end=$((SECONDS + DURATION))
while [ "$SECONDS" -lt "$end" ]; do
  # Each client issues 25 SELECTs, a slow query and one intentional error.
  "${DOCKER[@]}" exec "$PG_CTR" sh -c '
    (
      i=1
      while [ "$i" -le 25 ]; do
        echo "SELECT $i AS item_id WHERE $i = $i;"
        i=$((i + 1))
      done
      echo "SELECT pg_sleep(0.08);"
      echo "SELECT * FROM missing_orders_demo;"
    ) | PGSSLMODE=disable PGPASSWORD=dbtoppass psql -h 127.0.0.1 -U postgres -d dbtop >/dev/null 2>&1
  ' &
  pg_pid=$!
  "${DOCKER[@]}" exec "$MYSQL_CTR" sh -c '
    (
      i=1
      while [ "$i" -le 25 ]; do
        echo "SELECT id FROM (SELECT $i AS id) demo_n1 WHERE id = $i;"
        i=$((i + 1))
      done
      echo "SELECT SLEEP(0.06);"
      echo "SELECT * FROM missing_payments_demo;"
    ) | mysql --ssl-mode=DISABLED --get-server-public-key -h 127.0.0.1 -uroot -pdbtoppass dbtop --force >/dev/null 2>&1
  ' &
  mysql_pid=$!
  wait "$pg_pid"
  wait "$mysql_pid"
done
echo "==> Demo traffic finished."
