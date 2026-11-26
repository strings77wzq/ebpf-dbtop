package ui

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"time"

	tea "github.com/charmbracelet/bubbletea"
)

// Row is the UI-owned immutable display model for one aggregated SQL fingerprint.
type Row struct {
	PID         uint32
	Source      string
	Engine      string
	QPS         float64
	P50MS       float64
	P99MS       float64
	Count       uint64
	Errors      uint64
	LastError   string
	NPlusOne    bool
	Peak1sRate  int
	Fingerprint string
}

// ViewData is an immutable point-in-time frame passed into the TUI renderer.
type ViewData struct {
	Version       string
	Ports         []uint16
	WindowSeconds float64
	TotalQPS      float64
	TotalQueries  uint64
	TotalErrors   uint64
	NPlusOneCount int
	ActiveConns   int
	DroppedEvents uint64
	TLSFrames     uint64
	Rows          []Row
}

// FetchFunc pulls an immutable ViewData snapshot sorted by sortBy ("p99"|"qps"|"errors"|"count").
type FetchFunc func(sortBy string) ViewData

type tickMsg time.Time

type model struct {
	fetch    FetchFunc
	interval time.Duration
	sortBy   string
	paused   bool
	width    int
	height   int
	data     ViewData
}

// Run starts the interactive htop-style TUI until the user quits or ctx is canceled.
func Run(ctx context.Context, interval time.Duration, initialSort string, fetch FetchFunc) error {
	if interval <= 0 {
		interval = 500 * time.Millisecond
	}
	sortBy := normalizeSortKey(initialSort)
	m := model{
		fetch:    fetch,
		interval: interval,
		sortBy:   sortBy,
		width:    120,
		height:   30,
		data:     fetch(sortBy),
	}

	p := tea.NewProgram(m, tea.WithAltScreen(), tea.WithContext(ctx))
	_, err := p.Run()
	if err != nil && errors.Is(err, tea.ErrProgramKilled) && ctx.Err() != nil {
		return nil
	}
	return err
}

func normalizeSortKey(s string) string {
	switch strings.ToLower(strings.TrimSpace(s)) {
	case "qps":
		return "qps"
	case "errors", "err":
		return "errors"
	case "count":
		return "count"
	default:
		return "p99"
	}
}

func (m model) Init() tea.Cmd {
	return tickEvery(m.interval)
}

func tickEvery(d time.Duration) tea.Cmd {
	return tea.Tick(d, func(t time.Time) tea.Msg {
		return tickMsg(t)
	})
}

func (m model) Update(msg tea.Msg) (tea.Model, tea.Cmd) {
	switch msg := msg.(type) {
	case tea.WindowSizeMsg:
		m.width = msg.Width
		m.height = msg.Height
		return m, nil

	case tea.KeyMsg:
		switch msg.String() {
		case "ctrl+c", "q":
			return m, tea.Quit
		case " ":
			m.paused = !m.paused
			return m, nil
		case "1", "p":
			m.sortBy = "p99"
			m.data = m.fetch(m.sortBy)
			return m, nil
		case "2", "r":
			m.sortBy = "qps"
			m.data = m.fetch(m.sortBy)
			return m, nil
		case "3", "e":
			m.sortBy = "errors"
			m.data = m.fetch(m.sortBy)
			return m, nil
		case "4", "c":
			m.sortBy = "count"
			m.data = m.fetch(m.sortBy)
			return m, nil
		}

	case tickMsg:
		if !m.paused {
			m.data = m.fetch(m.sortBy)
		}
		return m, tickEvery(m.interval)
	}
	return m, nil
}

func (m model) View() string {
	return RenderFrame(m.data, m.sortBy, m.paused, m.width, m.height)
}

// RenderFrame renders one deterministic ANSI frame (pure function for fast unit testing).
func RenderFrame(d ViewData, sortBy string, paused bool, width, height int) string {
	if width < 80 {
		width = 80
	}
	if height < 12 {
		height = 12
	}

	var b strings.Builder

	// Top status banner (ANSI bold cyan).
	stateTag := "LIVE"
	if paused {
		stateTag = "PAUSED"
	}
	fmt.Fprintf(&b, "\033[1;36mebpf-dbtop %s\033[0m [%s]  ports=%v  win=%.0fs  conns=%d  sort=\033[1m%s\033[0m\n",
		d.Version, stateTag, d.Ports, d.WindowSeconds, d.ActiveConns, strings.ToUpper(sortBy))

	dropColor := "\033[32m"
	if d.DroppedEvents > 0 {
		dropColor = "\033[1;31m"
	}
	errColor := "\033[32m"
	if d.TotalErrors > 0 {
		errColor = "\033[1;31m"
	}
	n1Color := "\033[32m"
	if d.NPlusOneCount > 0 {
		n1Color = "\033[1;33m"
	}

	fmt.Fprintf(&b, "QPS: \033[1m%.1f\033[0m  Total: %d  Errors: %s%d\033[0m  N+1: %s%d\033[0m  Dropped: %s%d\033[0m  TLS/Skip: %d\n",
		d.TotalQPS, d.TotalQueries, errColor, d.TotalErrors, n1Color, d.NPlusOneCount, dropColor, d.DroppedEvents, d.TLSFrames)

	b.WriteString(strings.Repeat("─", width) + "\n")

	// Table header.
	fixedCols := 78
	sqlWidth := width - fixedCols
	if sqlWidth < 20 {
		sqlWidth = 20
	}
	fmt.Fprintf(&b, "\033[1m%-7s %-18s %-8s %7s %8s %8s %6s %5s  %s\033[0m\n",
		"PID", "SOURCE", "ENGINE", "QPS", "P50ms", "P99ms", "COUNT", "ERR", "NORMALIZED SQL")

	maxRows := height - 6
	if maxRows < 1 {
		maxRows = 1
	}

	if len(d.Rows) == 0 {
		b.WriteString("\n  (waiting for plaintext MySQL/PostgreSQL traffic on configured ports...)\n")
	} else {
		shown := len(d.Rows)
		if shown > maxRows {
			shown = maxRows
		}
		for i := 0; i < shown; i++ {
			r := d.Rows[i]
			sqlText := r.Fingerprint
			if r.NPlusOne {
				sqlText = fmt.Sprintf("[N+1 %d/s] %s", r.Peak1sRate, sqlText)
			}
			if r.Errors > 0 && r.LastError != "" {
				sqlText = fmt.Sprintf("[%s] %s", r.LastError, sqlText)
			}
			sqlText = truncate(sqlText, sqlWidth)

			prefix := ""
			suffix := ""
			switch {
			case r.Errors > 0:
				prefix, suffix = "\033[31m", "\033[0m"
			case r.NPlusOne || r.P99MS >= 100:
				prefix, suffix = "\033[33m", "\033[0m"
			}

			fmt.Fprintf(&b, "%s%-7d %-18s %-8s %7.1f %8.2f %8.2f %6d %5d  %s%s\n",
				prefix,
				r.PID,
				truncate(r.Source, 18),
				truncate(r.Engine, 8),
				r.QPS,
				r.P50MS,
				r.P99MS,
				r.Count,
				r.Errors,
				sqlText,
				suffix,
			)
		}
	}

	b.WriteString("\n\033[2mKeys: [1/p] P99  [2/r] QPS  [3/e] Errors  [4/c] Count  [Space] Pause  [q/Ctrl+C] Quit\033[0m\n")
	return b.String()
}

func truncate(s string, max int) string {
	if max <= 3 || len(s) <= max {
		return s
	}
	return s[:max-3] + "..."
}
