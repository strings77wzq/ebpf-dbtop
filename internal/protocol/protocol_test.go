package protocol

import (
	"bytes"
	"encoding/binary"
	"net/netip"
	"testing"
)

func makeMySQLPacket(seq byte, payload []byte) []byte {
	n := len(payload)
	buf := make([]byte, 4+n)
	buf[0] = byte(n)
	buf[1] = byte(n >> 8)
	buf[2] = byte(n >> 16)
	buf[3] = seq
	copy(buf[4:], payload)
	return buf
}

func makePGFrame(msgType byte, body []byte) []byte {
	buf := make([]byte, 5+len(body))
	buf[0] = msgType
	binary.BigEndian.PutUint32(buf[1:5], uint32(4+len(body)))
	copy(buf[5:], body)
	return buf
}

func basePacket(isTX bool, dport uint16, ts uint64, payload []byte) Packet {
	return Packet{
		TimestampNS: ts,
		CgroupID:    99,
		PID:         1234,
		Comm:        "app",
		SrcAddr:     netip.MustParseAddr("127.0.0.1"),
		SrcPort:     45000,
		DstAddr:     netip.MustParseAddr("127.0.0.1"),
		DstPort:     dport,
		IsTX:        isTX,
		OrigLen:     uint32(len(payload)),
		Payload:     payload,
	}
}

func TestMySQLQueryPrepareExecuteAndError(t *testing.T) {
	tr := NewTracker(128)

	// 1. COM_QUERY + ResultSet + trailing result chunks (must not desync or emit duplicates)
	qPkt := makeMySQLPacket(0, append([]byte{mysqlComQuery}, []byte("SELECT * FROM orders WHERE id = 42")...))
	if out := tr.Feed(basePacket(true, 3306, 1_000_000, qPkt)); len(out) != 0 {
		t.Fatalf("expected no sample on TX, got %+v", out)
	}
	rsHead := makeMySQLPacket(1, []byte{0x02}) // 2 columns result set header
	out := tr.Feed(basePacket(false, 3306, 52_000_000, rsHead))
	if len(out) != 1 {
		t.Fatalf("expected 1 sample, got %d", len(out))
	}
	if out[0].Engine != EngineMySQL || out[0].LatencyNS != 51_000_000 || out[0].ErrorCode != "" {
		t.Fatalf("unexpected sample: %+v", out[0])
	}
	// Subsequent huge result chunks (seq_id=2,3) must be ignored cleanly.
	if extra := tr.Feed(basePacket(false, 3306, 53_000_000, makeMySQLPacket(2, []byte("row-data")))); len(extra) != 0 {
		t.Fatalf("expected trailing chunk ignored, got %+v", extra)
	}

	// 2. COM_STMT_PREPARE -> OK(stmt_id=7) -> COM_STMT_EXECUTE(stmt_id=7) -> ERR(1064)
	prepPkt := makeMySQLPacket(0, append([]byte{mysqlComStmtPrepare}, []byte("SELECT name FROM users WHERE id = ?")...))
	tr.Feed(basePacket(true, 3306, 60_000_000, prepPkt))

	okPrepBody := make([]byte, 12)
	okPrepBody[0] = mysqlRespOK
	binary.LittleEndian.PutUint32(okPrepBody[1:5], 7)
	if out := tr.Feed(basePacket(false, 3306, 61_000_000, makeMySQLPacket(1, okPrepBody))); len(out) != 0 {
		t.Fatalf("expected no sample on successful prepare, got %+v", out)
	}

	execBody := make([]byte, 5)
	execBody[0] = mysqlComStmtExecute
	binary.LittleEndian.PutUint32(execBody[1:5], 7)
	tr.Feed(basePacket(true, 3306, 70_000_000, makeMySQLPacket(0, execBody)))

	errBody := []byte{mysqlRespERR, 0x28, 0x04, '#', '4', '2', '0', '0', '0'} // 0x0428 = 1064
	out = tr.Feed(basePacket(false, 3306, 85_000_000, makeMySQLPacket(1, errBody)))
	if len(out) != 1 {
		t.Fatalf("expected 1 error sample, got %d", len(out))
	}
	if out[0].RawSQL != "SELECT name FROM users WHERE id = ?" || out[0].ErrorCode != "MySQL:1064" || out[0].LatencyNS != 15_000_000 {
		t.Fatalf("unexpected prepared execute error sample: %+v", out[0])
	}
}

func TestPostgresSimpleAndPipelinedExtendedQuery(t *testing.T) {
	tr := NewTracker(128)

	// 1. Simple Query 'Q' -> CommandComplete 'C' + ReadyForQuery 'Z'
	qFrame := makePGFrame('Q', []byte("SELECT pg_sleep(0.05)\x00"))
	tr.Feed(basePacket(true, 5432, 10_000_000, qFrame))

	resp := append(makePGFrame('C', []byte("SELECT 1\x00")), makePGFrame('Z', []byte{'I'})...)
	out := tr.Feed(basePacket(false, 5432, 62_000_000, resp))
	if len(out) != 1 || out[0].Engine != EnginePostgres || out[0].LatencyNS != 52_000_000 {
		t.Fatalf("unexpected PG simple query sample: %+v", out)
	}

	// 2. Pipelined Parse('P') + Bind('B') + Execute('E') + Sync('S') in ONE tcp_sendmsg (pgx style)
	var pipe bytes.Buffer
	pipe.Write(makePGFrame('P', []byte("stmt1\x00SELECT * FROM items WHERE sku = $1\x00\x00\x00")))
	pipe.Write(makePGFrame('B', []byte("portal1\x00stmt1\x00\x00\x00\x00\x00\x00\x00")))
	pipe.Write(makePGFrame('E', []byte("portal1\x00\x00\x00\x00\x00")))
	pipe.Write(makePGFrame('S', nil))
	tr.Feed(basePacket(true, 5432, 100_000_000, pipe.Bytes()))

	// Backend replies ParseComplete('1') + BindComplete('2') + ErrorResponse('E' SQLSTATE 42P01) + ReadyForQuery('Z')
	var errResp bytes.Buffer
	errResp.Write(makePGFrame('1', nil))
	errResp.Write(makePGFrame('2', nil))
	errResp.Write(makePGFrame('E', []byte("SERROR\x00C42P01\x00Mrelation \"items\" does not exist\x00\x00")))
	errResp.Write(makePGFrame('Z', []byte{'I'}))

	out = tr.Feed(basePacket(false, 5432, 105_000_000, errResp.Bytes()))
	if len(out) != 1 {
		t.Fatalf("expected 1 PG pipeline error sample, got %d", len(out))
	}
	if out[0].RawSQL != "SELECT * FROM items WHERE sku = $1" || out[0].ErrorCode != "PG:42P01" || out[0].LatencyNS != 5_000_000 {
		t.Fatalf("unexpected PG pipeline sample: %+v", out[0])
	}
}

func TestPostgresTLSDetectedHonestly(t *testing.T) {
	tr := NewTracker(16)
	tr.Feed(basePacket(true, 5432, 1, pgSSLRequestMagic))
	tr.Feed(basePacket(false, 5432, 2, []byte{'S'}))
	// Subsequent encrypted application data must increment TLSFrames and emit zero bogus SQL.
	if out := tr.Feed(basePacket(true, 5432, 3, []byte{0x17, 0x03, 0x03, 0x00, 0x20, 0xaa})); len(out) != 0 {
		t.Fatalf("expected no SQL from TLS frame, got %+v", out)
	}
	if tr.Stats().TLSFrames < 2 {
		t.Fatalf("expected TLSFrames >= 2, got %+v", tr.Stats())
	}
}

func TestTrackerLRUEviction(t *testing.T) {
	tr := NewTracker(2)
	for i := uint16(1); i <= 4; i++ {
		ev := basePacket(true, 5432, uint64(i)*1000, makePGFrame('Q', []byte("SELECT 1\x00")))
		ev.SrcPort = 40000 + i
		tr.Feed(ev)
	}
	st := tr.Stats()
	if st.ActiveConns != 2 || st.EvictedConns != 2 {
		t.Fatalf("expected ActiveConns=2 EvictedConns=2, got %+v", st)
	}
}

func TestMySQL790BytePacketNotMisclassifiedAsTLS(t *testing.T) {
	tr := NewTracker(16)
	// Test both payload lengths 790 (0x000316 LE -> 0x16 0x03 0x00) and
	// 791 (0x000317 LE -> 0x17 0x03 0x00), which collide with naive TLS byte sniffing.
	for i, targetLen := range []int{790, 791} {
		prefix := "SELECT '"
		suffix := "'"
		pad := targetLen - 1 - len(prefix) - len(suffix) // -1 for COM_QUERY command byte
		rawSQL := prefix + string(bytes.Repeat([]byte("a"), pad)) + suffix
		pkt := makeMySQLPacket(0, append([]byte{mysqlComQuery}, []byte(rawSQL)...))
		if len(pkt)-4 != targetLen {
			t.Fatalf("expected payload len %d, got %d", targetLen, len(pkt)-4)
		}
		ev := basePacket(true, 3306, uint64(1_000_000+i*10_000_000), pkt[:512])
		ev.SrcPort = 46000 + uint16(i)
		ev.OrigLen = uint32(len(pkt))
		tr.Feed(ev)

		rx := basePacket(false, 3306, uint64(6_000_000+i*10_000_000), makeMySQLPacket(1, []byte{0x01}))
		rx.SrcPort = ev.SrcPort
		out := tr.Feed(rx)
		if len(out) != 1 || out[0].Engine != EngineMySQL || !out[0].Truncated {
			t.Fatalf("len=%d: expected truncated MySQL query sample (not TLS), got %+v stats=%+v", targetLen, out, tr.Stats())
		}
	}
	if tr.Stats().TLSFrames != 0 {
		t.Fatalf("expected 0 TLSFrames for 790B/791B plaintext MySQL packets, got %d", tr.Stats().TLSFrames)
	}
}

func TestPostgresTwoStepParseErrorCaptured(t *testing.T) {
	tr := NewTracker(16)
	// Two-step driver (e.g. database/sql + lib/pq) sends Parse + Describe + Sync first,
	// and Postgres rejects a missing table with ErrorResponse before Execute is ever sent.
	var tx bytes.Buffer
	tx.Write(makePGFrame('P', []byte("\x00SELECT * FROM nonexistent_table_xyz WHERE id = $1\x00\x00\x00")))
	tx.Write(makePGFrame('D', []byte("S\x00")))
	tx.Write(makePGFrame('S', nil))
	tr.Feed(basePacket(true, 5432, 10_000_000, tx.Bytes()))

	var rx bytes.Buffer
	rx.Write(makePGFrame('E', []byte("SERROR\x00C42P01\x00Mrelation \"nonexistent_table_xyz\" does not exist\x00\x00")))
	rx.Write(makePGFrame('Z', []byte{'I'}))

	out := tr.Feed(basePacket(false, 5432, 14_000_000, rx.Bytes()))
	if len(out) != 1 {
		t.Fatalf("expected 1 parse-error sample, got %d", len(out))
	}
	if out[0].RawSQL != "SELECT * FROM nonexistent_table_xyz WHERE id = $1" || out[0].ErrorCode != "PG:42P01" {
		t.Fatalf("unexpected parse-error sample: %+v", out[0])
	}
}

func TestCustomPortAutoDetection(t *testing.T) {
	tr := NewTracker(16)
	// MySQL server greeting on custom mapped port 13306 (seq=0, proto=0x0a).
	greeting := makeMySQLPacket(0, append([]byte{0x0a}, []byte("8.0.36\x00extra-handshake")...))
	tr.Feed(basePacket(false, 13306, 1_000, greeting))
	tr.Feed(basePacket(true, 13306, 2_000, makeMySQLPacket(0, append([]byte{mysqlComQuery}, []byte("SELECT 1")...))))
	out := tr.Feed(basePacket(false, 13306, 5_000, makeMySQLPacket(1, []byte{0x01})))
	if len(out) != 1 || out[0].Engine != EngineMySQL {
		t.Fatalf("expected auto-detected MySQL on 13306, got %+v", out)
	}

	// PG StartupMessage on custom mapped port 15432.
	startup := []byte{0x00, 0x00, 0x00, 0x10, 0x00, 0x03, 0x00, 0x00, 'u', 's', 'e', 'r', 0, 'p', 'g', 0}
	tr.Feed(basePacket(true, 15432, 1_000, startup))
	tr.Feed(basePacket(true, 15432, 2_000, makePGFrame('Q', []byte("SELECT 1\x00"))))
	out = tr.Feed(basePacket(false, 15432, 7_000, makePGFrame('C', []byte("SELECT 1\x00"))))
	if len(out) != 1 || out[0].Engine != EnginePostgres {
		t.Fatalf("expected auto-detected Postgres on 15432, got %+v", out)
	}
	if tr.Stats().UnknownFrames != 0 {
		t.Fatalf("expected 0 UnknownFrames with startup/greeting sniff, got %d", tr.Stats().UnknownFrames)
	}
}

func makeMySQLHandshakeResponse41(capFlags uint32) []byte {
	var body bytes.Buffer
	var hdr [32]byte
	binary.LittleEndian.PutUint32(hdr[0:4], capFlags)
	binary.LittleEndian.PutUint32(hdr[4:8], 16*1024*1024)
	hdr[8] = 45 // utf8mb4
	body.Write(hdr[:])
	body.WriteString("root\x00\x00")
	return makeMySQLPacket(1, body.Bytes())
}

func TestMySQLQueryAttributesZeroParams(t *testing.T) {
	tr := NewTracker(16)
	hs := makeMySQLHandshakeResponse41(mysqlCapQueryAttributes | 0x000fa685)
	tr.Feed(basePacket(true, 3306, 500_000, hs))

	// COM_QUERY with CLIENT_QUERY_ATTRIBUTES (param_count=0, param_set_count=1).
	qPayload := append([]byte{mysqlComQuery, 0x00, 0x01}, []byte("SELECT id FROM orders WHERE id = 1")...)
	tr.Feed(basePacket(true, 3306, 1_000_000, makeMySQLPacket(0, qPayload)))
	out := tr.Feed(basePacket(false, 3306, 4_000_000, makeMySQLPacket(1, []byte{0x01})))
	if len(out) != 1 {
		t.Fatalf("expected 1 sample, got %d", len(out))
	}
	if out[0].RawSQL != "SELECT id FROM orders WHERE id = 1" {
		t.Fatalf("unexpected RawSQL: %q", out[0].RawSQL)
	}
}

func TestMySQLQueryAttributesMidConnectionAttach(t *testing.T) {
	tr := NewTracker(16)
	// No HandshakeResponse41 observed; leading 0x00 0x01 prefix must still be stripped cleanly.
	qPayload := append([]byte{mysqlComQuery, 0x00, 0x01}, []byte("SELECT 1")...)
	tr.Feed(basePacket(true, 3306, 1_000_000, makeMySQLPacket(0, qPayload)))
	out := tr.Feed(basePacket(false, 3306, 2_000_000, makeMySQLPacket(1, []byte{0x01})))
	if len(out) != 1 {
		t.Fatalf("expected 1 sample, got %d", len(out))
	}
	if out[0].RawSQL != "SELECT 1" {
		t.Fatalf("unexpected RawSQL on mid-connection attach: %q", out[0].RawSQL)
	}
}

func TestMySQLQueryAttributesWithBoundParamsAndNull(t *testing.T) {
	tr := NewTracker(16)
	tr.Feed(basePacket(true, 3306, 500_000, makeMySQLHandshakeResponse41(mysqlCapQueryAttributes)))

	// 3 attributes: trace_id (VAR_STRING="req-1"), note (NULL in bitmap), uid (LONGLONG=42).
	var q bytes.Buffer
	q.WriteByte(mysqlComQuery)
	q.WriteByte(3)    // parameter_count = 3
	q.WriteByte(1)    // parameter_set_count = 1
	q.WriteByte(0x02) // null_bitmap: param index 1 is NULL
	q.WriteByte(0x01) // new_params_bind_flag = 1

	// Param 0 meta: VAR_STRING (0xfd), name="trace_id"
	q.Write([]byte{0xfd, 0x00, 8})
	q.WriteString("trace_id")
	// Param 1 meta: VAR_STRING (0xfd), name="note"
	q.Write([]byte{0xfd, 0x00, 4})
	q.WriteString("note")
	// Param 2 meta: LONGLONG (0x08), name="uid"
	q.Write([]byte{0x08, 0x00, 3})
	q.WriteString("uid")

	// Param 0 value: "req-1"
	q.WriteByte(5)
	q.WriteString("req-1")
	// Param 1 value: omitted (NULL)
	// Param 2 value: 8-byte little-endian int64(42)
	var uid [8]byte
	binary.LittleEndian.PutUint64(uid[:], 42)
	q.Write(uid[:])

	q.WriteString("SELECT * FROM users WHERE id = 42")

	tr.Feed(basePacket(true, 3306, 1_000_000, makeMySQLPacket(0, q.Bytes())))
	out := tr.Feed(basePacket(false, 3306, 5_000_000, makeMySQLPacket(1, []byte{0x01})))
	if len(out) != 1 {
		t.Fatalf("expected 1 sample, got %d", len(out))
	}
	if out[0].RawSQL != "SELECT * FROM users WHERE id = 42" {
		t.Fatalf("unexpected RawSQL with bound attributes: %q", out[0].RawSQL)
	}
}

func TestMySQLQueryAttributesTruncatedSkipped(t *testing.T) {
	tr := NewTracker(16)
	tr.Feed(basePacket(true, 3306, 500_000, makeMySQLHandshakeResponse41(mysqlCapQueryAttributes)))

	// Truncated attribute header/values must fail closed with zero bogus SQL samples.
	trunc := []byte{mysqlComQuery, 2, 1, 0x00, 0x01, 0xfd, 0x00, 4, 'k', 'e', 'y'}
	tr.Feed(basePacket(true, 3306, 1_000_000, makeMySQLPacket(0, trunc)))
	out := tr.Feed(basePacket(false, 3306, 3_000_000, makeMySQLPacket(1, []byte{0x01})))
	if len(out) != 0 {
		t.Fatalf("expected truncated attribute packet to emit 0 samples, got %+v", out)
	}
}

func BenchmarkTrackerMySQLQuery(b *testing.B) {
	tr := NewTracker(4096)
	tx := basePacket(true, 3306, 1_000_000, makeMySQLPacket(0, append([]byte{mysqlComQuery}, []byte("SELECT * FROM orders WHERE user_id = 42 AND status = 'paid'")...)))
	rx := basePacket(false, 3306, 2_500_000, makeMySQLPacket(1, []byte{0x02}))
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		tr.Feed(tx)
		tr.Feed(rx)
	}
}

func BenchmarkTrackerPostgresPipeline(b *testing.B) {
	tr := NewTracker(4096)
	var pipe bytes.Buffer
	pipe.Write(makePGFrame('P', []byte("\x00SELECT id, total FROM orders WHERE user_id = $1\x00\x00\x00")))
	pipe.Write(makePGFrame('B', []byte("\x00\x00\x00\x00\x00\x00\x00\x00")))
	pipe.Write(makePGFrame('E', []byte("\x00\x00\x00\x00\x00")))
	pipe.Write(makePGFrame('S', nil))
	tx := basePacket(true, 5432, 1_000_000, pipe.Bytes())
	rx := basePacket(false, 5432, 3_000_000, append(makePGFrame('C', []byte("SELECT 1\x00")), makePGFrame('Z', []byte{'I'})...))
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		tr.Feed(tx)
		tr.Feed(rx)
	}
}
