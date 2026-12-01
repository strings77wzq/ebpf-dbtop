package aggregator

import (
	"sync"
	"testing"
	"time"
)

func TestNormalizeSQL(t *testing.T) {
	cases := []struct {
		raw  string
		want string
	}{
		{
			raw:  "SELECT * FROM orders_2026 WHERE user_id = 42 AND email = 'alice@example.com'",
			want: "SELECT * FROM orders_2026 WHERE user_id = ? AND email = ?",
		},
		{
			raw:  "SELECT name FROM users WHERE id IN (1, 2, 3, 4, 5) -- fetch batch\n",
			want: "SELECT name FROM users WHERE id IN (?)",
		},
		{
			raw:  "/* trace:abc */ SELECT * FROM items WHERE sku = $1 AND price > 19.99 AND note = 'it''s ok'",
			want: "SELECT * FROM items WHERE sku = ? AND price > ? AND note = ?",
		},
		{
			raw:  "INSERT INTO logs (a, b) VALUES (1, 'x'), (2, 'y'), (3, 'z')",
			want: "INSERT INTO logs (a, b) VALUES (?)",
		},
	}

	for _, tc := range cases {
		if got := NormalizeSQL(tc.raw); got != tc.want {
			t.Fatalf("NormalizeSQL(%q)\n got: %q\nwant: %q", tc.raw, got, tc.want)
		}
	}
}

func TestStorePercentilesNPlusOneAndRaceSafety(t *testing.T) {
	st := NewStore(60 * time.Second)
	base := time.Now()

	// Record 100 latencies (1ms..100ms) across 2 seconds (should verify P50/P95/P99 & N+1 burst).
	for i := 1; i <= 100; i++ {
		st.Record(Observation{
			At:        base.Add(time.Duration(i*10) * time.Millisecond),
			PID:       100,
			CgroupID:  10,
			Source:    "ctr:api",
			Engine:    "postgres",
			RawSQL:    "SELECT * FROM orders WHERE id = 123",
			LatencyNS: uint64(i) * 1_000_000,
		})
	}
	// Record 1 error query.
	st.Record(Observation{
		At:        base.Add(500 * time.Millisecond),
		PID:       200,
		CgroupID:  20,
		Source:    "host:worker",
		Engine:    "mysql",
		RawSQL:    "UPDATE users SET name = 'bob' WHERE id = 9",
		LatencyNS: 250_000_000,
		ErrorCode: "MySQL:1064",
	})

	snap := st.Snapshot(base.Add(1500*time.Millisecond), SortByP99)
	if snap.TotalQueries != 101 || snap.TotalErrors != 1 || snap.NPlusOneCount != 1 {
		t.Fatalf("unexpected totals: %+v", snap)
	}
	if len(snap.Rows) != 2 {
		t.Fatalf("expected 2 rows, got %d", len(snap.Rows))
	}
	// Highest P99 first: 250ms error query should be row 0.
	if snap.Rows[0].P99MS != 250 || snap.Rows[0].Errors != 1 || snap.Rows[0].NPlusOne {
		t.Fatalf("unexpected row[0]: %+v", snap.Rows[0])
	}
	// Row 1 is the SELECT burst: P99=99ms, P95=95ms, P50=50ms, NPlusOne=true.
	if snap.Rows[1].P99MS != 99 || snap.Rows[1].P95MS != 95 || snap.Rows[1].P50MS != 50 || !snap.Rows[1].NPlusOne {
		t.Fatalf("unexpected row[1]: %+v", snap.Rows[1])
	}

	// Concurrent Record + Snapshot under -race.
	var wg sync.WaitGroup
	wg.Add(2)
	go func() {
		defer wg.Done()
		for i := 0; i < 200; i++ {
			st.Record(Observation{
				At:        time.Now(),
				PID:       100,
				Engine:    "mysql",
				RawSQL:    "SELECT 1",
				LatencyNS: 500_000,
			})
		}
	}()
	go func() {
		defer wg.Done()
		for i := 0; i < 50; i++ {
			_ = st.Snapshot(time.Now(), SortByQPS)
		}
	}()
	wg.Wait()
}

func TestStoreHighQPSNotCappedBySampleLimit(t *testing.T) {
	st := NewStore(60 * time.Second)
	// Align base to the next whole second after store start so all 6000 queries fall cleanly inside one 60s window.
	base := st.started.Truncate(time.Second).Add(time.Second)

	// 100 QPS for 60s = 6000 queries (> maxSamplesPerGroup=2048).
	for i := 0; i < 6000; i++ {
		latMS := uint64((i % 100) + 1) // 1ms..100ms repeating -> true P99 = 99ms
		st.Record(Observation{
			At:        base.Add(time.Duration(i*10) * time.Millisecond),
			PID:       300,
			CgroupID:  30,
			Source:    "ctr:hot-api",
			Engine:    "postgres",
			RawSQL:    "SELECT id FROM sessions WHERE token = 'abc'",
			LatencyNS: latMS * 1_000_000,
		})
	}

	snap := st.Snapshot(base.Add(60*time.Second), SortByQPS)
	if snap.TotalQueries != 6000 {
		t.Fatalf("expected TotalQueries=6000, got %d", snap.TotalQueries)
	}
	if len(snap.Rows) != 1 {
		t.Fatalf("expected 1 active row, got %d", len(snap.Rows))
	}
	row := snap.Rows[0]
	if row.WindowCount != 6000 {
		t.Fatalf("expected WindowCount=6000 (not capped at %d), got %d", maxSamplesPerGroup, row.WindowCount)
	}
	if row.QPS < 99.0 || row.QPS > 101.0 {
		t.Fatalf("expected QPS ~100.0, got %.2f", row.QPS)
	}
	if snap.TotalQPS < 99.0 || snap.TotalQPS > 101.0 {
		t.Fatalf("expected TotalQPS ~100.0, got %.2f", snap.TotalQPS)
	}
	if row.Peak1sRate < 99 || !row.NPlusOne {
		t.Fatalf("expected Peak1sRate>=99 and NPlusOne=true, got peak=%d n+1=%v", row.Peak1sRate, row.NPlusOne)
	}
	if row.P99MS < 98.0 || row.P99MS > 100.0 {
		t.Fatalf("expected bounded latency ring P99 ~99ms, got %.2f", row.P99MS)
	}
}

func TestStoreExpiredGroupOmittedFromActiveWindow(t *testing.T) {
	st := NewStore(60 * time.Second)
	base := st.started.Truncate(time.Second).Add(time.Second)

	st.Record(Observation{
		At:        base,
		PID:       400,
		Engine:    "mysql",
		RawSQL:    "SELECT 1",
		LatencyNS: 2_000_000,
	})

	// After 61s the sample has slid completely out of the 60s window.
	snap := st.Snapshot(base.Add(61*time.Second), SortByP99)
	if snap.TotalQueries != 1 {
		t.Fatalf("expected lifetime TotalQueries=1, got %d", snap.TotalQueries)
	}
	if len(snap.Rows) != 0 {
		t.Fatalf("expected expired group omitted from active rows, got %+v", snap.Rows)
	}
	if snap.TotalQPS != 0 {
		t.Fatalf("expected TotalQPS=0 after window expiry, got %.2f", snap.TotalQPS)
	}
}

func TestStoreSubSecondBurstAcrossSecondBoundary(t *testing.T) {
	st := NewStore(60 * time.Second)
	base := st.started.Truncate(time.Second).Add(time.Second)

	// 25 queries spanning [base+0.70s, base+1.18s]: 15 in second 0, 10 in second 1.
	// Neither single 1-second bucket alone hits 20, yet the sliding 1s burst is 25 >= 20.
	for i := 0; i < 25; i++ {
		st.Record(Observation{
			At:        base.Add(700*time.Millisecond + time.Duration(i*20)*time.Millisecond),
			PID:       500,
			Engine:    "postgres",
			RawSQL:    "SELECT * FROM items WHERE id = 1",
			LatencyNS: 1_000_000,
		})
	}

	snap := st.Snapshot(base.Add(2*time.Second), SortByP99)
	if len(snap.Rows) != 1 {
		t.Fatalf("expected 1 row, got %d", len(snap.Rows))
	}
	if !snap.Rows[0].NPlusOne || snap.Rows[0].Peak1sRate < 25 {
		t.Fatalf("expected cross-second sliding 1s N+1 burst detected (peak>=25), got %+v", snap.Rows[0])
	}
}

func BenchmarkNormalizeSQL(b *testing.B) {
	raw := "/* trace=9812 */ SELECT id, email, total FROM orders_2026 WHERE user_id = 42 AND status = 'paid' AND sku IN (101, 102, 103, 104)"
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		_ = NormalizeSQL(raw)
	}
}

func BenchmarkStoreRecord(b *testing.B) {
	st := NewStore(60 * time.Second)
	obs := Observation{
		At:        time.Now(),
		PID:       1234,
		CgroupID:  42,
		Source:    "ctr:orders-api",
		Engine:    "postgres",
		RawSQL:    "SELECT id, total FROM orders WHERE user_id = 42 AND status = 'paid'",
		LatencyNS: 2_500_000,
	}
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		st.Record(obs)
	}
}
