package aggregator

import (
	"math"
	"sort"
	"strings"
	"sync"
	"time"
)

const (
	// NPlusOneThreshold defines the deterministic v0.1 burst rule:
	// >= 20 executions of the same SELECT fingerprint from the same (PID, CgroupID) within 1 second.
	NPlusOneThreshold = 20

	defaultWindow      = 60 * time.Second
	maxTrackedGroups   = 2048
	maxSamplesPerGroup = 2048
	nPlusOneWindow     = time.Second
)

// SortBy selects how Snapshot rows are ordered.
type SortBy string

const (
	SortByP99    SortBy = "p99"
	SortByQPS    SortBy = "qps"
	SortByErrors SortBy = "errors"
	SortByCount  SortBy = "count"
)

// Observation is a single normalized-ready SQL execution record fed into Store.
type Observation struct {
	At        time.Time
	PID       uint32
	CgroupID  uint64
	Source    string // Resolved host/container label (e.g. "ctr:orders-api" or "host:psql")
	Engine    string // "mysql" | "postgres"
	RawSQL    string
	LatencyNS uint64
	ErrorCode string
}

// Row is an immutable aggregated view of one (PID, Source, Engine, Fingerprint) group.
type Row struct {
	PID         uint32  `json:"pid"`
	CgroupID    uint64  `json:"cgroup_id"`
	Source      string  `json:"source"`
	Engine      string  `json:"engine"`
	Fingerprint string  `json:"sql"`
	Count       uint64  `json:"count"`
	WindowCount int     `json:"window_count"`
	QPS         float64 `json:"qps"`
	P50MS       float64 `json:"p50_ms"`
	P95MS       float64 `json:"p95_ms"`
	P99MS       float64 `json:"p99_ms"`
	MaxMS       float64 `json:"max_ms"`
	Errors      uint64  `json:"errors"`
	LastError   string  `json:"last_error,omitempty"`
	NPlusOne    bool    `json:"n_plus_one"`
	Peak1sRate  int     `json:"peak_1s_rate"`
}

// Snapshot is an immutable point-in-time read view safe for lock-free TUI/JSON rendering.
type Snapshot struct {
	CapturedAt    time.Time `json:"captured_at"`
	WindowSeconds float64   `json:"window_seconds"`
	TotalQueries  uint64    `json:"total_queries"`
	TotalErrors   uint64    `json:"total_errors"`
	TotalQPS      float64   `json:"total_qps"`
	NPlusOneCount int       `json:"n_plus_one_count"`
	Rows          []Row     `json:"rows"`
}

type groupKey struct {
	pid         uint32
	cgroupID    uint64
	engine      string
	fingerprint string
}

type samplePoint struct {
	at        time.Time
	latencyNS uint64
	isErr     bool
}

type secBucket struct {
	sec   int64
	count int
}

type groupState struct {
	key        groupKey
	source     string
	isSelect   bool
	totalCount uint64
	totalErrs  uint64
	lastErr    string
	lastSeen   time.Time

	// Layer 1 (exact counting): fixed 1-second ring buckets spanning the active window
	// so WindowCount, QPS, and Peak1sRate scale beyond maxSamplesPerGroup.
	secBuckets []secBucket

	// Layer 2 (bounded latency sampling): circular buffer capped at maxSamplesPerGroup.
	// Overwriting in place via sampleHead avoids Go sub-slice backing-array retention.
	samples    []samplePoint
	sampleHead int // next overwrite index once len(samples) == maxSamplesPerGroup
}

// Store is the sole owner of sliding-window SQL metrics.
// Concurrency-safe via sync.RWMutex: designed for one hot writer (app event loop)
// and periodic readers (TUI tick / --json shutdown) reading immutable Snapshots.
type Store struct {
	mu      sync.RWMutex
	window  time.Duration
	started time.Time
	groups  map[groupKey]*groupState
	total   uint64
	errors  uint64
}

// NewStore creates a Store with the given sliding window (defaulting to 60s if <= 0).
func NewStore(window time.Duration) *Store {
	if window <= 0 {
		window = defaultWindow
	}
	return &Store{
		window:  window,
		started: time.Now(),
		groups:  make(map[groupKey]*groupState),
	}
}

// Record ingests one completed SQL Observation safely under lock.
// Normalizes SQL outside the write lock to keep the critical section O(1).
func (s *Store) Record(obs Observation) {
	// Normalize outside s.mu.Lock() so regex/token scanning never blocks Snapshot readers.
	fp := NormalizeSQL(obs.RawSQL)
	if fp == "" {
		return
	}
	at := obs.At
	if at.IsZero() {
		at = time.Now()
	}

	key := groupKey{
		pid:         obs.PID,
		cgroupID:    obs.CgroupID,
		engine:      obs.Engine,
		fingerprint: fp,
	}

	s.mu.Lock()
	defer s.mu.Unlock()

	// Lifetime counters are monotonic across the process lifetime even after groups age out.
	s.total++
	if obs.ErrorCode != "" {
		s.errors++
	}

	g, ok := s.groups[key]
	if !ok {
		// Enforce hard group cardinality bound to prevent unbounded memory growth under dynamic SQL.
		if len(s.groups) >= maxTrackedGroups {
			s.evictOldestLocked()
		}
		g = &groupState{
			key:        key,
			source:     obs.Source,
			isSelect:   strings.HasPrefix(strings.ToUpper(fp), "SELECT "),
			secBuckets: make([]secBucket, s.bucketSlots()),
		}
		s.groups[key] = g
	}

	if obs.Source != "" {
		g.source = obs.Source
	}
	g.totalCount++
	if at.After(g.lastSeen) {
		g.lastSeen = at
	}
	if obs.ErrorCode != "" {
		g.totalErrs++
		g.lastErr = obs.ErrorCode
	}

	// Layer 1 (exact 1s ring buckets): map unix second to fixed slot.
	// Guard with `sec > b.sec` so out-of-order late events never clobber a newer second bucket.
	sec := at.Unix()
	slot := int(sec % int64(len(g.secBuckets)))
	if slot < 0 {
		slot += len(g.secBuckets)
	}
	b := &g.secBuckets[slot]
	if b.count == 0 || sec > b.sec {
		b.sec = sec
		b.count = 1
	} else if b.sec == sec {
		b.count++
	}

	// Layer 2 (bounded circular latency ring): grow lazily for low-frequency SQL,
	// then overwrite oldest entry in place once full (zero reallocations after warmup).
	pt := samplePoint{
		at:        at,
		latencyNS: obs.LatencyNS,
		isErr:     obs.ErrorCode != "",
	}
	if len(g.samples) < maxSamplesPerGroup {
		g.samples = append(g.samples, pt)
	} else {
		g.samples[g.sampleHead] = pt
		g.sampleHead++
		if g.sampleHead == maxSamplesPerGroup {
			g.sampleHead = 0
		}
	}
}

// bucketSlots allocates +2 headroom over the window seconds so boundary seconds
// never wrap onto active slots inside [cutoff, now].
func (s *Store) bucketSlots() int {
	secs := int(math.Ceil(s.window.Seconds()))
	if secs < 1 {
		secs = 1
	}
	return secs + 2
}

// Snapshot computes an immutable sliding-window Snapshot sorted by sortBy.
// Safe for concurrent calls; omits groups with zero observations in the active window
// while keeping lifetime TotalQueries and TotalErrors intact.
func (s *Store) Snapshot(now time.Time, sortBy SortBy) Snapshot {
	if now.IsZero() {
		now = time.Now()
	}
	cutoff := now.Add(-s.window)
	// Round up the oldest valid bucket second when cutoff has sub-second remainder
	// so partially expired observations from the prior second are not over-counted.
	oldestValidSec := cutoff.Unix()
	if cutoff.Nanosecond() > 0 {
		oldestValidSec++
	}
	nowSec := now.Unix()

	// Hold RLock only while reading group maps/rings; sort Rows after unlocking.
	s.mu.RLock()
	elapsed := now.Sub(s.started).Seconds()
	if elapsed < 1 {
		elapsed = 1
	}
	effectiveWindow := math.Min(elapsed, s.window.Seconds())

	rows := make([]Row, 0, len(s.groups))
	var totalWindowQueries int
	var nPlusOneCount int

	for _, g := range s.groups {
		// Fast-path expiry (Option 2a): skip groups whose newest query already slid out of [cutoff, now].
		if g.lastSeen.Before(cutoff) {
			continue
		}

		// Layer 1 scan: aggregate exact active-window count and per-second peak across 1s ring buckets.
		bucketWindowCount := 0
		bucketPeak1s := 0
		for _, b := range g.secBuckets {
			if b.count == 0 || b.sec < oldestValidSec || b.sec > nowSec {
				continue
			}
			bucketWindowCount += b.count
			if b.count > bucketPeak1s {
				bucketPeak1s = b.count
			}
		}

		// Layer 2 scan: walk circular ring in chronological order from sampleHead to collect active latencies.
		nSamples := len(g.samples)
		latencies := make([]float64, 0, nSamples)
		var maxMS float64
		for i := 0; i < nSamples; i++ {
			idx := g.sampleHead + i
			if idx >= nSamples {
				idx -= nSamples
			}
			sp := g.samples[idx]
			if sp.at.Before(cutoff) || sp.at.After(now) {
				continue
			}
			ms := float64(sp.latencyNS) / 1e6
			latencies = append(latencies, ms)
			if ms > maxMS {
				maxMS = ms
			}
		}

		// Reconcile counting vs sampling layers:
		//   - low QPS (<= maxSamplesPerGroup): len(latencies) preserves exact nanosecond boundary count;
		//   - high QPS (> maxSamplesPerGroup): bucketWindowCount removes the 2048-sample ceiling.
		windowCount := bucketWindowCount
		if len(latencies) > windowCount {
			windowCount = len(latencies)
		}
		if windowCount == 0 {
			continue
		}

		// Combine sliding sub-second N+1 peak (catches bursts straddling a second boundary)
		// with exact 1s bucket peak (preserves true peak rate under high QPS > 2048/s).
		peak1s := computePeak1sRing(g.samples, g.sampleHead, cutoff, now)
		if bucketPeak1s > peak1s {
			peak1s = bucketPeak1s
		}

		isN1 := g.isSelect && peak1s >= NPlusOneThreshold
		if isN1 {
			nPlusOneCount++
		}

		totalWindowQueries += windowCount
		sort.Float64s(latencies)

		rows = append(rows, Row{
			PID:         g.key.pid,
			CgroupID:    g.key.cgroupID,
			Source:      g.source,
			Engine:      g.key.engine,
			Fingerprint: g.key.fingerprint,
			Count:       g.totalCount,
			WindowCount: windowCount,
			QPS:         float64(windowCount) / effectiveWindow,
			P50MS:       percentile(latencies, 0.50),
			P95MS:       percentile(latencies, 0.95),
			P99MS:       percentile(latencies, 0.99),
			MaxMS:       maxMS,
			Errors:      g.totalErrs,
			LastError:   g.lastErr,
			NPlusOne:    isN1,
			Peak1sRate:  peak1s,
		})
	}

	snap := Snapshot{
		CapturedAt:    now,
		WindowSeconds: effectiveWindow,
		TotalQueries:  s.total,
		TotalErrors:   s.errors,
		TotalQPS:      float64(totalWindowQueries) / effectiveWindow,
		NPlusOneCount: nPlusOneCount,
		Rows:          rows,
	}
	s.mu.RUnlock()

	sortRows(snap.Rows, sortBy)
	return snap
}

func (s *Store) evictOldestLocked() {
	var oldestKey groupKey
	var oldestTime time.Time
	first := true
	for k, g := range s.groups {
		if first || g.lastSeen.Before(oldestTime) {
			oldestKey = k
			oldestTime = g.lastSeen
			first = false
		}
	}
	if !first {
		delete(s.groups, oldestKey)
	}
}

// computePeak1sRing runs a two-pointer 1-second sliding-window scan directly over
// the circular latency ring in chronological order without copying the underlying slice.
func computePeak1sRing(samples []samplePoint, head int, cutoff, now time.Time) int {
	n := len(samples)
	if n == 0 {
		return 0
	}
	at := func(i int) time.Time {
		idx := head + i
		if idx >= n {
			idx -= n
		}
		return samples[idx].at
	}

	left := 0
	for left < n && at(left).Before(cutoff) {
		left++
	}
	peak := 0
	for right := left; right < n; right++ {
		rt := at(right)
		if rt.After(now) {
			break
		}
		for rt.Sub(at(left)) > nPlusOneWindow {
			left++
		}
		if cur := right - left + 1; cur > peak {
			peak = cur
		}
	}
	return peak
}

func percentile(sorted []float64, p float64) float64 {
	if len(sorted) == 0 {
		return 0
	}
	idx := int(math.Ceil(p*float64(len(sorted)))) - 1
	if idx < 0 {
		idx = 0
	}
	if idx >= len(sorted) {
		idx = len(sorted) - 1
	}
	return sorted[idx]
}

func sortRows(rows []Row, by SortBy) {
	sort.Slice(rows, func(i, j int) bool {
		switch by {
		case SortByQPS:
			if rows[i].QPS != rows[j].QPS {
				return rows[i].QPS > rows[j].QPS
			}
		case SortByErrors:
			if rows[i].Errors != rows[j].Errors {
				return rows[i].Errors > rows[j].Errors
			}
		case SortByCount:
			if rows[i].Count != rows[j].Count {
				return rows[i].Count > rows[j].Count
			}
		default: // SortByP99
			if rows[i].P99MS != rows[j].P99MS {
				return rows[i].P99MS > rows[j].P99MS
			}
		}
		return rows[i].Count > rows[j].Count
	})
}
