package protocol

import (
	"bytes"
	"encoding/binary"
	"fmt"
)

// PostgreSQL v3 SSLRequest magic packet (8 bytes: length=8, code=80877103).
var pgSSLRequestMagic = []byte{0x00, 0x00, 0x00, 0x08, 0x04, 0xd2, 0x16, 0x2f}

func (t *Tracker) handlePostgresTX(c *connState, ts uint64, payload []byte, origLen uint32) {
	if len(payload) == 0 {
		return
	}

	// Detect SSLRequest handshake packet.
	if len(payload) == 8 && bytes.Equal(payload, pgSSLRequestMagic) {
		c.pgPendingSSL = true
		return
	}

	// Skip unframed StartupMessage (first 4B length, next 4B protocol 0x00030000).
	if len(payload) >= 8 && payload[4] == 0x00 && payload[5] == 0x03 && payload[6] == 0x00 && payload[7] == 0x00 {
		c.seenPlaintext = true
		return
	}

	// Loop through pipelined PG v3 frames inside a single tcp_sendmsg buffer
	// (e.g. pgx / lib/pq sends Parse + Bind + Describe + Execute + Sync together).
	off := 0
	for off+5 <= len(payload) {
		msgType := payload[off]
		msgLen := binary.BigEndian.Uint32(payload[off+1 : off+5])
		if msgLen < 4 {
			break
		}

		frameEnd := off + 1 + int(msgLen)
		truncated := false
		if frameEnd > len(payload) {
			frameEnd = len(payload)
			truncated = true
		}
		body := payload[off+5 : frameEnd]

		switch msgType {
		case 'Q': // Simple Query: query\0
			c.seenPlaintext = true
			sql := cleanSQLString(readCString(body))
			if sql != "" {
				c.pgPendingParseSQL = ""
				c.inFlight = &inFlightQuery{
					sql:       sql,
					startNS:   ts,
					truncated: truncated || origLen > uint32(len(payload)),
				}
			}

		case 'P': // Parse: stmtName\0 query\0 [numParams...]
			c.seenPlaintext = true
			stmtName, rest, ok := splitCString(body)
			if ok {
				queryBytes, _, _ := splitCString(rest)
				sql := cleanSQLString(queryBytes)
				if sql != "" {
					if c.pgStmts == nil {
						c.pgStmts = make(map[string]string)
					}
					if len(c.pgStmts) < maxStmtsPerConn || len(stmtName) == 0 {
						c.pgStmts[string(stmtName)] = sql
					}
					c.pgPendingParseSQL = sql
					c.pgPendingParseStartNS = ts
					c.pgPendingParseTrunc = truncated || origLen > uint32(len(payload))
				}
			}

		case 'B': // Bind: portalName\0 stmtName\0 ...
			c.seenPlaintext = true
			portalName, rest, ok := splitCString(body)
			if ok {
				stmtName, _, ok2 := splitCString(rest)
				if ok2 {
					if c.pgPortals == nil {
						c.pgPortals = make(map[string]string)
					}
					if len(c.pgPortals) < maxStmtsPerConn || len(portalName) == 0 {
						c.pgPortals[string(portalName)] = string(stmtName)
					}
				}
			}

		case 'E': // Execute: portalName\0 maxRows(4B)
			c.seenPlaintext = true
			portalName, _, ok := splitCString(body)
			if ok {
				stmtName := c.pgPortals[string(portalName)]
				sql := c.pgStmts[stmtName]
				if sql == "" {
					if stmtName != "" {
						sql = fmt.Sprintf("EXECUTE %s", stmtName)
					} else {
						sql = "EXECUTE unnamed"
					}
				}
				c.pgPendingParseSQL = ""
				c.inFlight = &inFlightQuery{
					sql:       sql,
					startNS:   ts,
					truncated: truncated || origLen > uint32(len(payload)),
				}
			}

		case 'C': // Close: 'S'|'P' + name\0
			if len(body) >= 2 {
				kind := body[0]
				name := string(readCString(body[1:]))
				if kind == 'S' {
					delete(c.pgStmts, name)
				} else if kind == 'P' {
					delete(c.pgPortals, name)
				}
			}

		case 'S', 'D', 'H': // Sync, Describe, Flush — valid pipeline control frames
		case 'X': // Terminate
			c.inFlight = nil
			return
		default:
			// Unrecognized tag -> stop scanning this packet safely.
			return
		}

		if truncated {
			break
		}
		off = frameEnd
	}
}

func (t *Tracker) handlePostgresRX(c *connState, ts uint64, cgroupID uint64, pid uint32, comm string, dport uint16, payload []byte) []QuerySample {
	if len(payload) == 0 {
		return nil
	}

	// Single-byte SSL negotiation reply ('S' = TLS accepted, 'N' = plaintext).
	if c.pgPendingSSL && len(payload) == 1 {
		c.pgPendingSSL = false
		if payload[0] == 'S' {
			c.encrypted = true
			c.engine = EngineTLS
			t.stats.TLSFrames++
		}
		return nil
	}

	if c.inFlight == nil && c.pgPendingParseSQL == "" {
		// Expected for trailing chunks of large SELECT result sets.
		return nil
	}

	// Scan PG v3 backend frames in the captured slice.
	// Prefer an ErrorResponse ('E') if present; otherwise settle TTFB on
	// CommandComplete ('C'), ReadyForQuery ('Z'), RowDescription ('T'),
	// DataRow ('D'), EmptyQueryResponse ('I'), or NoData ('n').
	off := 0
	settled := false
	parseComplete := false
	var errCode string

	for off+5 <= len(payload) {
		msgType := payload[off]
		msgLen := binary.BigEndian.Uint32(payload[off+1 : off+5])
		if msgLen < 4 {
			break
		}

		frameEnd := off + 1 + int(msgLen)
		truncated := false
		if frameEnd > len(payload) {
			frameEnd = len(payload)
			truncated = true
		}
		body := payload[off+5 : frameEnd]

		switch msgType {
		case 'E': // ErrorResponse: series of (tagByte, cstring), terminated by 0x00
			code := parsePGSQLState(body)
			if code != "" {
				errCode = "PG:" + code
			} else {
				errCode = "PG:ERR"
			}
			settled = true
		case 'C', 'Z', 'T', 'D', 'I', 'n':
			settled = true
		case '1':
			// ParseComplete: clear pending two-step Parse state (successful Prepare is not an execution).
			parseComplete = true
		case '2', '3', 't', 'N', 'S', 'K':
			// BindComplete, CloseComplete, ParameterDescription, Notice, ParamStatus:
			// keep scanning this buffer for the actual Execute completion/error.
		default:
			// Unknown tag (possibly mid-stream chunk of a huge DataRow); stop scanning.
			off = len(payload)
			continue
		}

		if errCode != "" || truncated {
			break
		}
		off = frameEnd
	}

	// Handle two-step Parse (e.g. database/sql Prepare or lib/pq query with args before Execute).
	if c.inFlight == nil {
		if errCode != "" && c.pgPendingParseSQL != "" {
			sql := c.pgPendingParseSQL
			startNS := c.pgPendingParseStartNS
			trunc := c.pgPendingParseTrunc
			c.pgPendingParseSQL = ""
			return []QuerySample{{
				TimestampNS: ts,
				CgroupID:    cgroupID,
				PID:         pid,
				Comm:        comm,
				DstPort:     dport,
				Engine:      EnginePostgres,
				RawSQL:      sql,
				LatencyNS:   safeSub(ts, startNS),
				ErrorCode:   errCode,
				Truncated:   trunc,
			}}
		}
		if parseComplete || settled {
			c.pgPendingParseSQL = ""
		}
		return nil
	}

	if !settled {
		return nil
	}

	req := c.inFlight
	c.inFlight = nil
	c.pgPendingParseSQL = ""

	return []QuerySample{{
		TimestampNS: ts,
		CgroupID:    cgroupID,
		PID:         pid,
		Comm:        comm,
		DstPort:     dport,
		Engine:      EnginePostgres,
		RawSQL:      req.sql,
		LatencyNS:   safeSub(ts, req.startNS),
		ErrorCode:   errCode,
		Truncated:   req.truncated,
	}}
}

func parsePGSQLState(body []byte) string {
	off := 0
	for off < len(body) {
		tag := body[off]
		if tag == 0 {
			break
		}
		off++
		val, rest, ok := splitCString(body[off:])
		if tag == 'C' && len(val) > 0 {
			return string(val)
		}
		if !ok {
			break
		}
		off = len(body) - len(rest)
	}
	return ""
}

func readCString(b []byte) []byte {
	if idx := bytes.IndexByte(b, 0); idx >= 0 {
		return b[:idx]
	}
	return b
}

func splitCString(b []byte) (head, rest []byte, foundNull bool) {
	if idx := bytes.IndexByte(b, 0); idx >= 0 {
		return b[:idx], b[idx+1:], true
	}
	return b, nil, false
}
