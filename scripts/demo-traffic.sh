#!/usr/bin/env bash
set -euo pipefail

# Spins up temporary local PostgreSQL 16 + MySQL 8.0 containers (--network host)
# and generates live slow queries, errors, and N+1 bursts for 30s so you can watch
# or record `sudo ./ebpf-dbtop` in another terminal.

PG_CTR="ebpf-dbtop-demo-pg"
MYSQL_CTR="ebpf-dbtop-demo-mysql"
DURATION="${DEMO_SECONDS:-30}"

SUDO=""
if [ "$(id -u)" -ne 0 ]; then
  SUDO="sudo"
fi

cleanup() {
  $SUDO docker rm -f "$PG_CTR" "$MYSQL_CTR" >/dev/null 2>&1 || true
}
trap cleanup EXIT INT TERM

cleanup
echo "==> Starting demo Postgres 16 (:5432) and MySQL 8.0 (:3306)..."
$SUDO docker run -d --name "$PG_CTR" --network host -e POSTGRES_PASSWORD=dbtoppass -e POSTGRES_DB=dbtop postgres:16-alpine >/dev/null
$SUDO docker run -d --name "$MYSQL_CTR" --network host -e MYSQL_ROOT_PASSWORD=dbtoppass -e MYSQL_DATABASE=dbtop mysql:8.0 --mysqlx=0 >/dev/null

echo "==> Waiting for DB readiness..."
for _ in $(seq 1 60); do
  $SUDO docker exec "$PG_CTR" pg_isready -h 127.0.0.1 -p 5432 -U postgres -d dbtop >/dev/null 2>&1 && break
  sleep 1
done
for _ in $(seq 1 90); do
  $SUDO docker exec "$MYSQL_CTR" mysql -h 127.0.0.1 -P 3306 -uroot -pdbtoppass -e "SELECT 1" dbtop >/dev/null 2>&1 && break
  sleep 1
done

echo "==> Ready! Run \`sudo ./ebpf-dbtop\` in another terminal. Generating traffic for ${DURATION}s..."
end=$((SECONDS + DURATION))
while [ $SECONDS -lt $end ]; do
  # Trigger N+1 burst (25 SELECTs from a single PID inside the container -> shows ctr:<name> + [N+1]),
  # slow queries, and missing-table errors across Postgres & MySQL.
  $SUDO docker exec "$PG_CTR" sh -c '
    (
      i=1
      while [ "$i" -le 25 ]; do
        echo "SELECT $i AS item_id WHERE $i = $i;"
        i=$((i + 1))
      done
      echo "SELECT pg_sleep(0.08);"
      echo "SELECT * FROM missing_orders_demo;"
    ) | PGPASSWORD=dbtoppass psql -h 127.0.0.1 -U postgres -d dbtop >/dev/null 2>&1 || true
  ' &
  $SUDO docker exec "$MYSQL_CTR" sh -c '
    (
      i=1
      while [ "$i" -le 25 ]; do
        echo "SELECT id FROM (SELECT $i AS id) demo_n1 WHERE id = $i;"
        i=$((i + 1))
      done
      echo "SELECT SLEEP(0.06);"
      echo "SELECT * FROM missing_payments_demo;"
    ) | mysql -h 127.0.0.1 -uroot -pdbtoppass dbtop --force >/dev/null 2>&1 || true
  ' &
  wait
done
echo "==> Demo traffic finished."
