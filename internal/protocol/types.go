package protocol

import "net/netip"

// Engine identifies the database wire protocol detected on a connection.
type Engine string

const (
	EngineUnknown  Engine = "unknown"
	EngineMySQL    Engine = "mysql"
	EnginePostgres Engine = "postgres"
	EngineTLS      Engine = "tls"
)

// Packet is the protocol-layer input view of a captured TCP payload sample.
// Keeping this decoupled from internal/probe preserves the unidirectional internal/* DAG.
type Packet struct {
	TimestampNS uint64
	CgroupID    uint64
	PID         uint32
	Comm        string
	SrcAddr     netip.Addr
	SrcPort     uint16
	DstAddr     netip.Addr
	DstPort     uint16
	IsTX        bool // true = Client -> DB, false = DB -> Client
	OrigLen     uint32
	Payload     []byte
}

// ConnKey uniquely identifies a client-side TCP connection (4-tuple + PID).
type ConnKey struct {
	PID     uint32
	SrcAddr netip.Addr
	SrcPort uint16
	DstAddr netip.Addr
	DstPort uint16
}

// QuerySample is one completed (or failed) SQL request-response observation emitted
// by Tracker for downstream normalization and sliding-window aggregation.
type QuerySample struct {
	TimestampNS uint64
	CgroupID    uint64
	PID         uint32
	Comm        string
	DstPort     uint16
	Engine      Engine
	RawSQL      string
	LatencyNS   uint64
	ErrorCode   string // Empty on success; e.g. "MySQL:1064" or "PG:42P01"
	Truncated   bool   // True if raw SQL exceeded the kernel capture cap (512B)
}

// Stats exposes honest protocol-layer counters (e.g. encrypted/unknown frames).
type Stats struct {
	ActiveConns      int
	EvictedConns     uint64
	TLSFrames        uint64
	UnknownFrames    uint64
	UnmatchedReplies uint64
}
