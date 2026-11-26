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
