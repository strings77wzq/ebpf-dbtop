package protocol

import (
	"encoding/binary"
	"fmt"
	"strings"
)

// MySQL command bytes (client -> server).
const (
	mysqlComQuit        = 0x01
	mysqlComQuery       = 0x03
	mysqlComStmtPrepare = 0x16
	mysqlComStmtExecute = 0x17
	mysqlComStmtClose   = 0x19

	// Response header bytes (server -> client, seq_id == 1).
	mysqlRespOK  = 0x00
	mysqlRespERR = 0xff

	// HandshakeResponse41 / SSLRequest capability flags.
	mysqlCapClientSSL       = 0x00000800
	mysqlCapQueryAttributes = 0x08000000

	// Bounded sanity limit for query attributes in a single captured frame.
	maxMySQLQueryAttrs = 256
)

func (t *Tracker) handleMySQLTX(c *connState, ts uint64, payload []byte, origLen uint32) {
	if len(payload) < 5 {
		t.stats.UnknownFrames++
		return
	}

	pktLen := uint32(payload[0]) | uint32(payload[1])<<8 | uint32(payload[2])<<16
	seqID := payload[3]

	// Detect SSLRequest (seq_id == 1, 32-byte payload, CLIENT_SSL flag set) and
	// HandshakeResponse41 (seq_id == 1, >32-byte payload) to track CLIENT_QUERY_ATTRIBUTES.
	if seqID == 1 && len(payload) >= 8 {
		capFlags := binary.LittleEndian.Uint32(payload[4:8])
		if pktLen == 32 && capFlags&mysqlCapClientSSL != 0 {
			c.encrypted = true
			c.engine = EngineTLS
			t.stats.TLSFrames++
			return
		}
		if pktLen > 32 {
			if capFlags&mysqlCapQueryAttributes != 0 {
				c.mysqlQueryAttrs = true
			}
			return
		}
	}

	// Standard client commands always start at seq_id == 0.
	if seqID != 0 {
		return
	}

	cmd := payload[4]
	body := payload[5:]
	// Clamp body to packet boundary if entire frame fit inside the captured slice.
	if pktLen >= 1 && int(pktLen-1) < len(body) {
		body = body[:pktLen-1]
	}

	switch cmd {
	case mysqlComQuery:
		c.seenPlaintext = true
		sql := cleanSQLString(stripMySQLQueryAttributes(body, c.mysqlQueryAttrs))
		if sql == "" {
			return
		}
		c.inFlight = &inFlightQuery{
			sql:       sql,
			startNS:   ts,
			truncated: origLen > uint32(len(payload)),
		}

	case mysqlComStmtPrepare:
		c.seenPlaintext = true
		sql := cleanSQLString(body)
		if sql == "" {
			return
		}
		c.pendingPrepareSQL = sql
		c.pendingPrepareStartNS = ts
		c.pendingPrepareTrunc = origLen > uint32(len(payload))

	case mysqlComStmtExecute:
		c.seenPlaintext = true
		if len(body) < 4 {
			return
		}
		stmtID := binary.LittleEndian.Uint32(body[0:4])
		sql, ok := c.mysqlStmts[stmtID]
		if !ok {
			sql = fmt.Sprintf("EXECUTE stmt_%d", stmtID)
		}
		c.inFlight = &inFlightQuery{
			sql:     sql,
			startNS: ts,
		}

	case mysqlComStmtClose:
		c.seenPlaintext = true
		if len(body) >= 4 {
			stmtID := binary.LittleEndian.Uint32(body[0:4])
			delete(c.mysqlStmts, stmtID)
		}

	case mysqlComQuit:
		c.seenPlaintext = true
		c.inFlight = nil
	}
}

func (t *Tracker) handleMySQLRX(c *connState, ts uint64, cgroupID uint64, pid uint32, comm string, dport uint16, payload []byte) []QuerySample {
	if len(payload) < 5 {
		return nil
	}
	seqID := payload[3]
	if seqID != 1 {
		// Ignore subsequent packets of multi-packet result sets to prevent desync.
		return nil
	}

	firstByte := payload[4]

	// 1. Handle COM_STMT_PREPARE response first.
	if c.pendingPrepareSQL != "" {
		sql := c.pendingPrepareSQL
		startNS := c.pendingPrepareStartNS
		trunc := c.pendingPrepareTrunc
		c.pendingPrepareSQL = ""

		if firstByte == mysqlRespOK && len(payload) >= 9 {
			stmtID := binary.LittleEndian.Uint32(payload[5:9])
			if c.mysqlStmts == nil {
				c.mysqlStmts = make(map[uint32]string)
			}
			// Bound per-connection prepared statements to prevent unbounded growth.
			if len(c.mysqlStmts) < maxStmtsPerConn {
				c.mysqlStmts[stmtID] = sql
			}
			return nil
		}

		if firstByte == mysqlRespERR && len(payload) >= 7 {
			code := binary.LittleEndian.Uint16(payload[5:7])
			return []QuerySample{{
				TimestampNS: ts,
				CgroupID:    cgroupID,
				PID:         pid,
				Comm:        comm,
				DstPort:     dport,
				Engine:      EngineMySQL,
				RawSQL:      sql,
				LatencyNS:   safeSub(ts, startNS),
				ErrorCode:   fmt.Sprintf("MySQL:%d", code),
				Truncated:   trunc,
			}}
		}
		return nil
	}

	// 2. Pair response head with active in-flight query (COM_QUERY / COM_STMT_EXECUTE).
	if c.inFlight == nil {
		t.stats.UnmatchedReplies++
		return nil
	}

	req := c.inFlight
	c.inFlight = nil

	var errCode string
	if firstByte == mysqlRespERR && len(payload) >= 7 {
		code := binary.LittleEndian.Uint16(payload[5:7])
		errCode = fmt.Sprintf("MySQL:%d", code)
	}

	return []QuerySample{{
		TimestampNS: ts,
		CgroupID:    cgroupID,
		PID:         pid,
		Comm:        comm,
		DstPort:     dport,
		Engine:      EngineMySQL,
		RawSQL:      req.sql,
		LatencyNS:   safeSub(ts, req.startNS),
		ErrorCode:   errCode,
		Truncated:   req.truncated,
	}}
}

func cleanSQLString(b []byte) string {
	// Trim trailing null bytes or whitespace cleanly.
	s := strings.TrimRight(string(b), "\x00")
	return strings.TrimSpace(s)
}

func readMySQLLenEncInt(b []byte, off int) (val uint64, next int, ok bool) {
	if off < 0 || off >= len(b) {
		return 0, 0, false
	}
	first := b[off]
	switch {
	case first < 0xfb:
		return uint64(first), off + 1, true
	case first == 0xfc:
		if off+3 > len(b) {
			return 0, 0, false
		}
		return uint64(binary.LittleEndian.Uint16(b[off+1 : off+3])), off + 3, true
	case first == 0xfd:
		if off+4 > len(b) {
			return 0, 0, false
		}
		v := uint64(b[off+1]) | uint64(b[off+2])<<8 | uint64(b[off+3])<<16
		return v, off + 4, true
	case first == 0xfe:
		if off+9 > len(b) {
			return 0, 0, false
		}
		return binary.LittleEndian.Uint64(b[off+1 : off+9]), off + 9, true
	default:
		return 0, 0, false
	}
}

// stripMySQLQueryAttributes removes MySQL 8.0.23+ CLIENT_QUERY_ATTRIBUTES framing
// (parameter_count, parameter_set_count, and any bound metadata/values) before the SQL text.
func stripMySQLQueryAttributes(body []byte, negotiated bool) []byte {
	if !negotiated {
		// Handle mid-connection attaches where HandshakeResponse41 was missed:
		// zero-attribute COM_QUERY packets start with (param_count=0, param_set_count=1).
		if len(body) > 2 && body[0] == 0x00 && body[1] == 0x01 {
			return body[2:]
		}
		return body
	}

	paramCount, off, ok := readMySQLLenEncInt(body, 0)
	if !ok {
		return nil
	}
	paramSetCount, off, ok := readMySQLLenEncInt(body, off)
	if !ok || paramSetCount != 1 {
		return nil
	}
	if paramCount == 0 {
		return body[off:]
	}
	if paramCount > maxMySQLQueryAttrs {
		return nil
	}

	nullBitmapLen := int((paramCount + 7) / 8)
	if off+nullBitmapLen+1 > len(body) {
		return nil
	}
	nullBitmap := body[off : off+nullBitmapLen]
	off += nullBitmapLen
	if body[off] != 0x01 { // new_params_bind_flag
		return nil
	}
	off++

	fieldTypes := make([]byte, int(paramCount))
	for i := 0; i < int(paramCount); i++ {
		if off+2 > len(body) {
			return nil
		}
		fieldTypes[i] = body[off]
		off += 2 // type byte + unsigned/flags byte
		nameLen, nextOff, ok := readMySQLLenEncInt(body, off)
		if !ok || nameLen > uint64(len(body)-nextOff) {
			return nil
		}
		off = nextOff + int(nameLen)
	}

	for i := 0; i < int(paramCount); i++ {
		if (nullBitmap[i/8] & (1 << uint(i%8))) != 0 {
			continue
		}
		nextOff, ok := skipMySQLBinaryValue(body, off, fieldTypes[i])
		if !ok {
			return nil
		}
		off = nextOff
	}

	return body[off:]
}

func skipMySQLBinaryValue(b []byte, off int, fieldType byte) (int, bool) {
	switch fieldType {
	case 0x01: // TINY
		if off+1 > len(b) {
			return 0, false
		}
		return off + 1, true
	case 0x02, 0x0d: // SHORT, YEAR
		if off+2 > len(b) {
			return 0, false
		}
		return off + 2, true
	case 0x03, 0x04, 0x09: // LONG, FLOAT, INT24
		if off+4 > len(b) {
			return 0, false
		}
		return off + 4, true
	case 0x05, 0x08: // DOUBLE, LONGLONG
		if off+8 > len(b) {
			return 0, false
		}
		return off + 8, true
	case 0x06: // NULL
		return off, true
	case 0x07, 0x0a, 0x0b, 0x0c: // TIMESTAMP, DATE, TIME, DATETIME
		if off >= len(b) {
			return 0, false
		}
		n := int(b[off])
		if off+1+n > len(b) {
			return 0, false
		}
		return off + 1 + n, true
	case 0x00, 0x0f, 0x10: // DECIMAL, VARCHAR, BIT
		vLen, nextOff, ok := readMySQLLenEncInt(b, off)
		if !ok || vLen > uint64(len(b)-nextOff) {
			return 0, false
		}
		return nextOff + int(vLen), true
	default:
		if fieldType >= 0xf5 && fieldType <= 0xfe { // JSON, NEWDECIMAL, ENUM, SET, BLOBs, VAR_STRING, STRING
			vLen, nextOff, ok := readMySQLLenEncInt(b, off)
			if !ok || vLen > uint64(len(b)-nextOff) {
				return 0, false
			}
			return nextOff + int(vLen), true
		}
		return 0, false
	}
}

func safeSub(end, start uint64) uint64 {
	if end >= start {
		return end - start
	}
	return 0
}
