package aggregator

import (
	"regexp"
	"strings"
)

var (
	inListRe     = regexp.MustCompile(`(?i)\bIN\s*\(\s*\?(?:\s*,\s*\?)*\s*\)`)
	valuesListRe = regexp.MustCompile(`(?i)\bVALUES\s*\([^)]*\)(?:\s*,\s*\([^)]*\))+`)
)

// NormalizeSQL performs fast, zero-parser PII-safe SQL fingerprinting:
//   - strips /* ... */ and -- ... comments
//   - replaces single-quoted string literals with ?
//   - replaces numeric/hex literals and PostgreSQL $1/$2 positional parameters with ?
//   - collapses IN (?, ?, ...) -> IN (?) and multi-row VALUES (...), (...) -> VALUES (?)
//   - collapses repeated whitespace cleanly
func NormalizeSQL(raw string) string {
	var b strings.Builder
	b.Grow(len(raw))

	n := len(raw)
	lastSpace := true

	writeSpace := func() {
		if !lastSpace {
			b.WriteByte(' ')
			lastSpace = true
		}
	}

	i := 0
	for i < n {
		c := raw[i]

		// 1. Whitespace normalization.
		if c == ' ' || c == '\t' || c == '\n' || c == '\r' {
			writeSpace()
			i++
			continue
		}

		// 2. Single-line comment: -- ...
		if c == '-' && i+1 < n && raw[i+1] == '-' {
			i += 2
			for i < n && raw[i] != '\n' {
				i++
			}
			writeSpace()
			continue
		}

		// 3. Block comment: /* ... */
		if c == '/' && i+1 < n && raw[i+1] == '*' {
			i += 2
			for i+1 < n && !(raw[i] == '*' && raw[i+1] == '/') {
				i++
			}
			if i+1 < n {
				i += 2
			} else {
				i = n
			}
			writeSpace()
			continue
		}

		// 4. Single-quoted string literal (handles '' and \' escapes).
		if c == '\'' {
			b.WriteByte('?')
			lastSpace = false
			i++
			for i < n {
				if raw[i] == '\\' && i+1 < n {
					i += 2
					continue
				}
				if raw[i] == '\'' {
					if i+1 < n && raw[i+1] == '\'' {
						i += 2
						continue
					}
					i++
					break
				}
				i++
			}
			continue
		}

		// 5. PostgreSQL positional parameter ($1, $2, ...).
		if c == '$' && i+1 < n && isDigit(raw[i+1]) {
			b.WriteByte('?')
			lastSpace = false
			i++
			for i < n && isDigit(raw[i]) {
				i++
			}
			continue
		}

		// 6. Identifier (keep letters, digits, underscores together so orders_2026 isn't mangled).
		if isIdentStart(c) {
			start := i
			i++
			for i < n && isIdentPart(raw[i]) {
				i++
			}
			b.WriteString(raw[start:i])
			lastSpace = false
			continue
		}

		// 7. Hex literal (0x...) or decimal/float literal.
		if isDigit(c) {
			b.WriteByte('?')
			lastSpace = false
			if c == '0' && i+1 < n && (raw[i+1] == 'x' || raw[i+1] == 'X') {
				i += 2
				for i < n && isHexDigit(raw[i]) {
					i++
				}
			} else {
				i++
				for i < n && (isDigit(raw[i]) || raw[i] == '.') {
					i++
				}
			}
			continue
		}

		// 8. Punctuation / operators.
		b.WriteByte(c)
		lastSpace = false
		i++
	}

	out := strings.TrimSpace(b.String())
	out = inListRe.ReplaceAllString(out, "IN (?)")
	out = valuesListRe.ReplaceAllString(out, "VALUES (?)")
	return out
}

func isDigit(c byte) bool {
	return c >= '0' && c <= '9'
}

func isHexDigit(c byte) bool {
	return isDigit(c) || (c >= 'a' && c <= 'f') || (c >= 'A' && c <= 'F')
}

func isIdentStart(c byte) bool {
	return (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || c == '_'
}

func isIdentPart(c byte) bool {
	return isIdentStart(c) || isDigit(c)
}
