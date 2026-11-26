//go:build e2e

package e2e

import (
	"bufio"
	"bytes"
	"context"
	"database/sql"
	"encoding/json"
	"fmt"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"

	_ "github.com/go-sql-driver/mysql"
	_ "github.com/lib/pq"
	"github.com/strings77wzq/ebpf-dbtop/internal/aggregator"
	"github.com/strings77wzq/ebpf-dbtop/internal/app"
)

const (
	defaultMySQLHostPort = "127.0.0.1:3306"
	defaultPGHostPort    = "127.0.0.1:5432"
)

// TestMain supports re-executing this test binary as an isolated DB client child process
// so the parent E2E test can assert exact PID attribution against real MySQL & Postgres traffic.
func TestMain(m *testing.M) {
	if os.Getenv("E2E_CHILD_WORKLOAD") == "1" {
		if err := runChildWorkload(); err != nil {
			fmt.Fprintf(os.Stderr, "child workload failed: %v\n", err)
			os.Exit(1)
		}
		os.Exit(0)
	}
	os.Exit(m.Run())
}

func buildDSNs(mysqlAddr, pgAddr string) (string, string) {
	mysqlDSN := envOr("E2E_MYSQL_DSN", fmt.Sprintf("root:dbtoppass@tcp(%s)/dbtop?tls=false&allowNativePasswords=true&timeout=5s&readTimeout=5s", mysqlAddr))
	pgDSN := envOr("E2E_PG_DSN", fmt.Sprintf("postgres://postgres:dbtoppass@%s/dbtop?sslmode=disable&connect_timeout=5", pgAddr))
	return mysqlDSN, pgDSN
}

func runChildWorkload() error {
	mysqlAddr := envOr("E2E_MYSQL_ADDR", defaultMySQLHostPort)
	pgAddr := envOr("E2E_PG_ADDR", defaultPGHostPort)
	mysqlDSN, pgDSN := buildDSNs(mysqlAddr, pgAddr)

	if err := runMySQLWorkload(mysqlDSN); err != nil {
		return fmt.Errorf("mysql workload: %w", err)
	}
	if err := runPostgresWorkload(pgDSN); err != nil {
		return fmt.Errorf("postgres workload: %w", err)
	}
	return nil
}

func waitForDBReady(driver, dsn string, timeout time.Duration) error {
	deadline := time.Now().Add(timeout)
	var lastErr error
	for time.Now().Before(deadline) {
		db, err := sql.Open(driver, dsn)
		if err != nil {
			lastErr = err
			time.Sleep(250 * time.Millisecond)
			continue
		}
		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		err = db.PingContext(ctx)
		cancel()
		_ = db.Close()
		if err == nil {
			return nil
		}
		lastErr = err
		time.Sleep(250 * time.Millisecond)
	}
	return fmt.Errorf("%s not reachable from host after %v: %w", driver, timeout, lastErr)
}

func runMySQLWorkload(dsn string) error {
	db, err := sql.Open("mysql", dsn)
	if err != nil {
		return err
	}
	defer db.Close()
	db.SetMaxOpenConns(1)

	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()

	if err := db.PingContext(ctx); err != nil {
		return fmt.Errorf("ping: %w", err)
	}

	// 1. Slow query (~50ms RTT)
	for i := 0; i < 2; i++ {
		var ignored int
		if err := db.QueryRowContext(ctx, "SELECT SLEEP(0.05)").Scan(&ignored); err != nil {
			return fmt.Errorf("slow query: %w", err)
		}
	}

	// 2. Prepared statement (COM_STMT_PREPARE + COM_STMT_EXECUTE)
	stmt, err := db.PrepareContext(ctx, "SELECT ? + 42 AS prepared_mysql_probe")
	if err != nil {
		return fmt.Errorf("prepare: %w", err)
	}
	for _, v := range []int{10, 20, 30} {
		var res int
		if err := stmt.QueryRowContext(ctx, v).Scan(&res); err != nil {
			_ = stmt.Close()
			return fmt.Errorf("prepared exec: %w", err)
		}
	}
	_ = stmt.Close()

	// 3. Intentional error query (missing table -> MySQL:1146)
	_, err = db.QueryContext(ctx, "SELECT * FROM ebpf_dbtop_missing_table_e2e")
	if err == nil {
		return fmt.Errorf("expected error from missing MySQL table, got nil")
	}

	// 4. N+1 burst (25 rapid SELECTs within 1s with different literals to verify normalization + burst detection)
	for i := 1; i <= 25; i++ {
		var id int
		q := fmt.Sprintf("SELECT id FROM (SELECT %d AS id) e2e_n1_mysql WHERE id = %d", i, i)
		if err := db.QueryRowContext(ctx, q).Scan(&id); err != nil {
			return fmt.Errorf("n+1 query %d: %w", i, err)
		}
	}

	return nil
}

func runPostgresWorkload(dsn string) error {
	db, err := sql.Open("postgres", dsn)
	if err != nil {
		return err
	}
	defer db.Close()
	db.SetMaxOpenConns(1)

	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()

	if err := db.PingContext(ctx); err != nil {
		return fmt.Errorf("ping: %w", err)
	}

	// 1. Slow query (~50ms RTT)
	for i := 0; i < 2; i++ {
		var ignored string
		if err := db.QueryRowContext(ctx, "SELECT pg_sleep(0.05)::text").Scan(&ignored); err != nil {
			return fmt.Errorf("slow query: %w", err)
		}
	}

	// 2. Prepared statement (Extended Query: Parse + Bind + Execute)
	stmt, err := db.PrepareContext(ctx, "SELECT $1::int + 42 AS prepared_pg_probe")
	if err != nil {
		return fmt.Errorf("prepare: %w", err)
	}
	for _, v := range []int{10, 20, 30} {
		var res int
		if err := stmt.QueryRowContext(ctx, v).Scan(&res); err != nil {
			_ = stmt.Close()
			return fmt.Errorf("prepared exec: %w", err)
		}
	}
	_ = stmt.Close()

	// 3. Intentional error query (missing relation -> PG:42P01)
	_, err = db.QueryContext(ctx, "SELECT * FROM ebpf_dbtop_missing_table_e2e")
	if err == nil {
		return fmt.Errorf("expected error from missing Postgres table, got nil")
	}

	// 4. N+1 burst (25 rapid SELECTs within 1s with varying literals)
	for i := 1; i <= 25; i++ {
		var v int
		q := fmt.Sprintf("SELECT %d AS e2e_n1_pg WHERE %d = %d", i, i, i)
		if err := db.QueryRowContext(ctx, q).Scan(&v); err != nil {
			return fmt.Errorf("n+1 query %d: %w", i, err)
		}
	}

	return nil
}

func TestRealKernelMySQLAndPostgresE2E(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Fatalf("E2E test requires root / CAP_BPF privileges (run with sudo or ./scripts/run-e2e.sh)")
	}

	mysqlAddr := envOr("E2E_MYSQL_ADDR", defaultMySQLHostPort)
	pgAddr := envOr("E2E_PG_ADDR", defaultPGHostPort)

	_, mysqlPort, err := net.SplitHostPort(mysqlAddr)
	if err != nil {
		t.Fatalf("invalid E2E_MYSQL_ADDR %q: %v", mysqlAddr, err)
	}
	_, pgPort, err := net.SplitHostPort(pgAddr)
	if err != nil {
		t.Fatalf("invalid E2E_PG_ADDR %q: %v", pgAddr, err)
	}

	binPath := envOr("E2E_BINARY", filepath.Join("..", "ebpf-dbtop"))
	if _, err := os.Stat(binPath); err != nil {
		t.Fatalf("ebpf-dbtop binary not found at %q (run `make build` first): %v", binPath, err)
	}

	// Verify both databases accept real host-side TCP + driver auth BEFORE attaching eBPF,
	// avoiding container boot/init races and keeping startup retries out of captured metrics.
	mysqlDSN, pgDSN := buildDSNs(mysqlAddr, pgAddr)
	if err := waitForDBReady("mysql", mysqlDSN, 20*time.Second); err != nil {
		t.Fatalf("host readiness check failed: %v", err)
	}
	if err := waitForDBReady("postgres", pgDSN, 20*time.Second); err != nil {
		t.Fatalf("host readiness check failed: %v", err)
	}

	// Start the real compiled ebpf-dbtop binary in --json mode.
	portsArg := fmt.Sprintf("%s,%s", mysqlPort, pgPort)
	probeCmd := exec.Command(binPath, "--json", "--ports", portsArg)
	var stdoutBuf bytes.Buffer
	probeCmd.Stdout = &stdoutBuf

	stderrPipe, err := probeCmd.StderrPipe()
	if err != nil {
		t.Fatalf("stderr pipe: %v", err)
	}
	if err := probeCmd.Start(); err != nil {
		t.Fatalf("start ebpf-dbtop: %v", err)
	}

	// Wait deterministically for the "attached" readiness line on stderr (zero arbitrary sleep).
	readyCh := make(chan error, 1)
	var stderrLog bytes.Buffer
	go func() {
		sc := bufio.NewScanner(stderrPipe)
		sentReady := false
		for sc.Scan() {
			line := sc.Text()
			stderrLog.WriteString(line + "\n")
			if !sentReady && strings.Contains(line, "attached") {
				sentReady = true
				readyCh <- nil
			}
		}
		if !sentReady {
			readyCh <- fmt.Errorf("ebpf-dbtop exited before attaching (stderr=%q)", stderrLog.String())
		}
	}()

	select {
	case err := <-readyCh:
		if err != nil {
			_ = probeCmd.Process.Kill()
			_ = probeCmd.Wait()
			t.Fatal(err)
		}
	case <-time.After(5 * time.Second):
		_ = probeCmd.Process.Kill()
		_ = probeCmd.Wait()
		t.Fatalf("timed out waiting for ebpf-dbtop to attach (stderr=%q)", stderrLog.String())
	}

	// Launch isolated child process to generate real MySQL 8.0 + Postgres 16 traffic.
	selfExe, err := os.Executable()
	if err != nil {
		t.Fatalf("os.Executable: %v", err)
	}
	child := exec.Command(selfExe, "-test.run=^$")
	child.Env = append(os.Environ(), "E2E_CHILD_WORKLOAD=1")
	var childOut bytes.Buffer
	child.Stdout = &childOut
	child.Stderr = &childOut
	if err := child.Start(); err != nil {
		_ = probeCmd.Process.Signal(syscall.SIGINT)
		_ = probeCmd.Wait()
		t.Fatalf("start child workload: %v", err)
	}
	childPID := uint32(child.Process.Pid)
	if err := child.Wait(); err != nil {
		_ = probeCmd.Process.Signal(syscall.SIGINT)
		_ = probeCmd.Wait()
		t.Fatalf("child workload failed (pid=%d): %v\noutput:\n%s", childPID, err, childOut.String())
	}

	// Send SIGINT and assert graceful exit <= 1s with exit code 0 (design.md Section 4 #5).
	stopStart := time.Now()
	if err := probeCmd.Process.Signal(syscall.SIGINT); err != nil {
		t.Fatalf("send SIGINT to ebpf-dbtop: %v", err)
	}
	waitErr := probeCmd.Wait()
	stopElapsed := time.Since(stopStart)
	if waitErr != nil {
		t.Fatalf("ebpf-dbtop exited non-zero on SIGINT: %v\nstderr:\n%s", waitErr, stderrLog.String())
	}
	if stopElapsed > time.Second {
		t.Fatalf("ebpf-dbtop took %v to exit after SIGINT (must be <= 1s)", stopElapsed)
	}

	var report app.Report
	if err := json.Unmarshal(stdoutBuf.Bytes(), &report); err != nil {
		t.Fatalf("failed to parse JSON report: %v\nraw stdout:\n%s", err, stdoutBuf.String())
	}

	t.Logf("E2E Report: total_queries=%d total_errors=%d n_plus_one=%d dropped=%d exit=%v rows=%d",
		report.TotalQueries, report.TotalErrors, report.NPlusOneCount, report.DroppedEvents, stopElapsed, len(report.Rows))

	// Hard Assertion #4: zero dropped RingBuffer events.
	if report.DroppedEvents != 0 {
		t.Fatalf("expected dropped_events == 0, got %d", report.DroppedEvents)
	}

	findRow := func(engine, sqlSubstr string) *aggregator.Row {
		for i := range report.Rows {
			r := &report.Rows[i]
			if r.Engine == engine && r.PID == childPID && strings.Contains(r.Fingerprint, sqlSubstr) {
				return r
			}
		}
		return nil
	}

	dumpRows := func() string {
		b, _ := json.MarshalIndent(report.Rows, "", "  ")
		return string(b)
	}

	// Verify BOTH MySQL 8.0 and PostgreSQL 16 across all 4 workloads.
	type engineCheck struct {
		engine       string
		slowSubstr   string
		prepSubstr   string
		errSubstr    string
		errPrefix    string
		nPlusOneHint string
	}
	checks := []engineCheck{
		{
			engine:       "mysql",
			slowSubstr:   "SLEEP(?)",
			prepSubstr:   "prepared_mysql_probe",
			errSubstr:    "ebpf_dbtop_missing_table_e2e",
			errPrefix:    "MySQL:",
			nPlusOneHint: "e2e_n1_mysql",
		},
		{
			engine:       "postgres",
			slowSubstr:   "pg_sleep(?)",
			prepSubstr:   "prepared_pg_probe",
			errSubstr:    "ebpf_dbtop_missing_table_e2e",
			errPrefix:    "PG:",
			nPlusOneHint: "e2e_n1_pg",
		},
	}

	for _, c := range checks {
		slow := findRow(c.engine, c.slowSubstr)
		if slow == nil {
			t.Fatalf("[%s] missing slow query row (%q) for child pid=%d\nrows:\n%s", c.engine, c.slowSubstr, childPID, dumpRows())
		}
		if slow.Count < 2 || slow.P99MS < 45.0 {
			t.Fatalf("[%s] slow query assertion failed: want count>=2 p99_ms>=45, got %+v", c.engine, slow)
		}

		prep := findRow(c.engine, c.prepSubstr)
		if prep == nil {
			t.Fatalf("[%s] missing prepared statement row (%q) for child pid=%d\nrows:\n%s", c.engine, c.prepSubstr, childPID, dumpRows())
		}
		if prep.Count < 3 {
			t.Fatalf("[%s] prepared statement count < 3: %+v", c.engine, prep)
		}

		errRow := findRow(c.engine, c.errSubstr)
		if errRow == nil {
			t.Fatalf("[%s] missing error query row (%q) for child pid=%d\nrows:\n%s", c.engine, c.errSubstr, childPID, dumpRows())
		}
		if errRow.Errors < 1 || !strings.HasPrefix(errRow.LastError, c.errPrefix) {
			t.Fatalf("[%s] error query assertion failed: want errors>=1 prefix=%q, got %+v", c.engine, c.errPrefix, errRow)
		}

		n1 := findRow(c.engine, c.nPlusOneHint)
		if n1 == nil {
			t.Fatalf("[%s] missing N+1 burst row (%q) for child pid=%d\nrows:\n%s", c.engine, c.nPlusOneHint, childPID, dumpRows())
		}
		if n1.Count < 25 || !n1.NPlusOne || n1.Peak1sRate < aggregator.NPlusOneThreshold {
			t.Fatalf("[%s] N+1 burst assertion failed: want count>=25 n_plus_one=true peak>=%d, got %+v",
				c.engine, aggregator.NPlusOneThreshold, n1)
		}
	}
}

func envOr(key, fallback string) string {
	if v := strings.TrimSpace(os.Getenv(key)); v != "" {
		return v
	}
	return fallback
}
