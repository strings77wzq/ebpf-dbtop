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

	// HandshakeResponse41 / SSLRequest capability bit CLIENT_SSL (1 << 11).
	mysqlCapClientSSL = 0x00000800
)

func (t *Tracker) handleMySQLTX(c *connState, ts uint64, payload []byte, origLen uint32) {
	if len(payload) < 5 {
		t.stats.UnknownFrames++
		return
	}

	pktLen := uint32(payload[0]) | uint32(payload[1])<<8 | uint32(payload[2])<<16
	seqID := payload[3]

	// Detect SSLRequest (seq_id == 1, 32-byte payload, CLIENT_SSL flag set).
	if seqID == 1 && pktLen == 32 && len(payload) >= 8 {
		capFlags := binary.LittleEndian.Uint32(payload[4:8])
		if capFlags&mysqlCapClientSSL != 0 {
			c.encrypted = true
			c.engine = EngineTLS
			t.stats.TLSFrames++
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
		sql := cleanSQLString(body)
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

func safeSub(end, start uint64) uint64 {
	if end >= start {
		return end - start
	}
	return 0
}
