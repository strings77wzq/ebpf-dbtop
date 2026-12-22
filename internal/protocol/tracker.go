package protocol

import (
	"container/list"
	"encoding/binary"
)

const (
	defaultMaxConns = 4096
	maxStmtsPerConn = 512
)

type inFlightQuery struct {
	sql       string
	startNS   uint64
	truncated bool
}

type connState struct {
	key           ConnKey
	engine        Engine
	encrypted     bool
	seenPlaintext bool
	inFlight      *inFlightQuery

	// MySQL prepared-statement & capability state.
	mysqlQueryAttrs       bool
	pendingPrepareSQL     string
	pendingPrepareStartNS uint64
	pendingPrepareTrunc   bool
	mysqlStmts            map[uint32]string

	// PostgreSQL extended-query & SSL state.
	pgPendingSSL          bool
	pgPendingParseSQL     string
	pgPendingParseStartNS uint64
	pgPendingParseTrunc   bool
	pgStmts               map[string]string
	pgPortals             map[string]string

	lruElem *list.Element
}

// Tracker is the sole owner of per-connection wire-protocol state machines.
// Not concurrency-safe by design: driven from the single event-loop goroutine in internal/app.
type Tracker struct {
	maxConns int
	conns    map[ConnKey]*connState
	lru      *list.List
	stats    Stats

	// Optional explicit port -> engine overrides (defaults: 3306=mysql, 5432=postgres).
	portEngine map[uint16]Engine
}

// NewTracker constructs a connection tracker with bounded LRU eviction.
func NewTracker(maxConns int) *Tracker {
	if maxConns <= 0 {
		maxConns = defaultMaxConns
	}
	return &Tracker{
		maxConns: maxConns,
		conns:    make(map[ConnKey]*connState),
		lru:      list.New(),
		portEngine: map[uint16]Engine{
			3306: EngineMySQL,
			5432: EnginePostgres,
		},
	}
}

// SetPortEngine maps a custom port (e.g. mapped Docker port 15432) to a specific DB engine.
func (t *Tracker) SetPortEngine(port uint16, eng Engine) {
	t.portEngine[port] = eng
}

// Stats returns a snapshot of protocol tracking & TLS/unknown frame counters.
func (t *Tracker) Stats() Stats {
	st := t.stats
	st.ActiveConns = len(t.conns)
	return st
}

// Feed consumes one captured TCP Packet and returns any completed QuerySamples.
func (t *Tracker) Feed(ev Packet) []QuerySample {
	if len(ev.Payload) == 0 {
		return nil
	}

	key := ConnKey{
		PID:     ev.PID,
		SrcAddr: ev.SrcAddr,
		SrcPort: ev.SrcPort,
		DstAddr: ev.DstAddr,
		DstPort: ev.DstPort,
	}

	c := t.getOrCreate(key, ev)

	// Once a connection upgrades to TLS (or starts with raw TLS before any plaintext SQL),
	// honestly count frames as TLS without attempting plaintext SQL parsing.
	if c.encrypted || (!c.seenPlaintext && isTLSRecord(ev.Payload)) {
		c.encrypted = true
		c.engine = EngineTLS
		t.stats.TLSFrames++
		return nil
	}

	switch c.engine {
	case EngineMySQL:
		if ev.IsTX {
			t.handleMySQLTX(c, ev.TimestampNS, ev.Payload, ev.OrigLen)
			return nil
		}
		return t.handleMySQLRX(c, ev.TimestampNS, ev.CgroupID, ev.PID, ev.Comm, ev.DstPort, ev.Payload)

	case EnginePostgres:
		if ev.IsTX {
			t.handlePostgresTX(c, ev.TimestampNS, ev.Payload, ev.OrigLen)
			return nil
		}
		return t.handlePostgresRX(c, ev.TimestampNS, ev.CgroupID, ev.PID, ev.Comm, ev.DstPort, ev.Payload)

	default:
		t.stats.UnknownFrames++
		return nil
	}
}

func (t *Tracker) getOrCreate(key ConnKey, ev Packet) *connState {
	if c, ok := t.conns[key]; ok {
		t.lru.MoveToFront(c.lruElem)
		if c.engine == EngineUnknown {
			c.engine = t.detectEngine(ev)
		}
		return c
	}

	if len(t.conns) >= t.maxConns {
		if oldest := t.lru.Back(); oldest != nil {
			evicted := oldest.Value.(*connState)
			delete(t.conns, evicted.key)
			t.lru.Remove(oldest)
			t.stats.EvictedConns++
		}
	}

	c := &connState{
		key:    key,
		engine: t.detectEngine(ev),
	}
	c.lruElem = t.lru.PushFront(c)
	t.conns[key] = c
	return c
}

func (t *Tracker) detectEngine(ev Packet) Engine {
	if eng, ok := t.portEngine[ev.DstPort]; ok {
		return eng
	}
	// Fallback protocol sniffing for non-standard mapped ports (e.g. Docker 13306 / 15432).
	p := ev.Payload
	if ev.IsTX && len(p) >= 5 {
		// Check PostgreSQL v3 SSLRequest, StartupMessage, Simple Query ('Q'), or Parse ('P').
		if len(p) == 8 && p[4] == 0x04 && p[5] == 0xd2 && p[6] == 0x16 && p[7] == 0x2f {
			return EnginePostgres
		}
		if len(p) >= 8 && p[4] == 0x00 && p[5] == 0x03 && p[6] == 0x00 && p[7] == 0x00 {
			return EnginePostgres
		}
		if (p[0] == 'Q' || p[0] == 'P') && p[1] == 0x00 {
			return EnginePostgres
		}
		// Check MySQL seq_id == 0 + known command byte.
		if p[3] == 0x00 && (p[4] == mysqlComQuery || p[4] == mysqlComStmtPrepare || p[4] == mysqlComStmtExecute) {
			return EngineMySQL
		}
	}
	if !ev.IsTX && len(p) >= 10 {
		// MySQL initial server greeting: seq_id == 0, protocol version == 10 (0x0a).
		if p[3] == 0x00 && p[4] == 0x0a {
			return EngineMySQL
		}
	}
	return EngineUnknown
}

// isTLSRecord detects raw TLS ClientHello (0x16 0x03 0x01..0x03 ... 0x01) or mid-stream
// TLS 1.2/1.3 AppData (0x17 0x03 0x03 + plausible record length) on connections that
// have not seen plaintext SQL, avoiding false positives on 790B/791B MySQL packet headers.
func isTLSRecord(p []byte) bool {
	if len(p) < 6 {
		return false
	}
	if p[0] == 0x16 && p[1] == 0x03 && p[2] >= 0x01 && p[2] <= 0x03 && p[5] == 0x01 {
		return true
	}
	if p[0] == 0x17 && p[1] == 0x03 && p[2] == 0x03 {
		recLen := binary.BigEndian.Uint16(p[3:5])
		return recLen > 0 && recLen <= 16640
	}
	return false
}
