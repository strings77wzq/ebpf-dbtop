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

type groupState struct {
	key        groupKey
	source     string
	isSelect   bool
	totalCount uint64
	totalErrs  uint64
	lastErr    string
	lastSeen   time.Time
	samples    []samplePoint
}

// Store is the sole owner of sliding-window SQL metrics.
type Store struct {
	mu      sync.RWMutex
	window  time.Duration
	started time.Time
	groups  map[groupKey]*groupState
	total   uint64
	errors  uint64
}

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
func (s *Store) Record(obs Observation) {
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

	s.total++
	if obs.ErrorCode != "" {
		s.errors++
	}

	g, ok := s.groups[key]
	if !ok {
		if len(s.groups) >= maxTrackedGroups {
			s.evictOldestLocked()
		}
		g = &groupState{
			key:      key,
			source:   obs.Source,
			isSelect: strings.HasPrefix(strings.ToUpper(fp), "SELECT "),
		}
		s.groups[key] = g
	}

	if obs.Source != "" {
		g.source = obs.Source
	}
	g.totalCount++
	g.lastSeen = at
	if obs.ErrorCode != "" {
		g.totalErrs++
		g.lastErr = obs.ErrorCode
	}

	g.samples = append(g.samples, samplePoint{
		at:        at,
		latencyNS: obs.LatencyNS,
		isErr:     obs.ErrorCode != "",
	})
	if len(g.samples) > maxSamplesPerGroup {
		g.samples = g.samples[len(g.samples)-maxSamplesPerGroup:]
	}
}

// Snapshot computes an immutable sliding-window Snapshot sorted by sortBy.
func (s *Store) Snapshot(now time.Time, sortBy SortBy) Snapshot {
	if now.IsZero() {
		now = time.Now()
	}
	cutoff := now.Add(-s.window)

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
		latencies := make([]float64, 0, len(g.samples))
		recent1s := 0
		oneSecCutoff := now.Add(-nPlusOneWindow)
		var maxMS float64

		for _, sp := range g.samples {
			if sp.at.Before(cutoff) {
				continue
			}
			ms := float64(sp.latencyNS) / 1e6
			latencies = append(latencies, ms)
			if ms > maxMS {
				maxMS = ms
			}
			if !sp.at.Before(oneSecCutoff) {
				recent1s++
			}
		}

		// Compute peak 1-second burst inside the active window (so short bursts aren't missed between UI ticks).
		peak1s := computePeak1s(g.samples, cutoff)
		if recent1s > peak1s {
			peak1s = recent1s
		}

		isN1 := g.isSelect && peak1s >= NPlusOneThreshold
		if isN1 {
			nPlusOneCount++
		}

		totalWindowQueries += len(latencies)
		sort.Float64s(latencies)

		rows = append(rows, Row{
			PID:         g.key.pid,
			CgroupID:    g.key.cgroupID,
			Source:      g.source,
			Engine:      g.key.engine,
			Fingerprint: g.key.fingerprint,
			Count:       g.totalCount,
			WindowCount: len(latencies),
			QPS:         float64(len(latencies)) / effectiveWindow,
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

func computePeak1s(samples []samplePoint, cutoff time.Time) int {
	// Two-pointer scan over monotonically ordered timestamps.
	left := 0
	for left < len(samples) && samples[left].at.Before(cutoff) {
		left++
	}
	peak := 0
	for right := left; right < len(samples); right++ {
		for samples[right].at.Sub(samples[left].at) > nPlusOneWindow {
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
