package tui

import (
	"fmt"
	"strings"
	"time"

	"github.com/SamNet-dev/findns/internal/scanner"
	tea "github.com/charmbracelet/bubbletea"
)

func updateResults(m Model, msg tea.Msg) (Model, tea.Cmd) {
	key, ok := msg.(tea.KeyMsg)
	if !ok {
		return m, nil
	}
	_, rows, _, visible := m.resultsLayout()
	last := max(len(rows)-visible, 0)
	switch key.String() {
	case "up", "k":
		m.scroll--
	case "down", "j":
		m.scroll++
	case "pgup":
		m.scroll -= visible
	case "pgdown", " ":
		m.scroll += visible
	case "home", "g":
		m.scroll = 0
	case "end", "G":
		m.scroll = last
	case "esc":
		m.err, m.notes = nil, nil
		return m, m.openConfig()
	}
	m.scroll = min(max(m.scroll, 0), last)
	return m, nil
}

func (m Model) maxScroll() int {
	if m.screen != screenResults {
		return 0
	}
	_, rows, _, visible := m.resultsLayout()
	return max(len(rows)-visible, 0)
}

// resultsLayout splits the screen into a fixed head, scrolling rows and a fixed
// footer. If the terminal is too small for that, the head scrolls too.
func (m Model) resultsLayout() (head, rows, foot []string, visible int) {
	head, rows = m.resultsHead(), nil
	records, title := m.resultRecords()
	if len(records) > 0 {
		var header []string
		header, rows = m.table(records)
		head = append(append(head, "", title), header...)
	}
	if m.saved {
		foot = append(foot, "")
		foot = append(foot, m.wrap(dimStyle, "Saved to "+m.output)...)
		if len(m.report.Passed) > 0 {
			foot = append(foot, m.wrap(dimStyle, "IP list  "+scanner.DefaultIPListPath(m.output))...)
		}
	}
	foot = append(foot, "", dimStyle.Render("  ↑/↓ pgup/pgdn scroll  esc settings  q quit"))
	if m.height <= 0 {
		return head, rows, foot, len(rows)
	}
	visible = m.height - len(head) - len(foot)
	if visible < min(5, len(rows)) || visible < 0 {
		rows, head = append(head, rows...), nil
		if m.height-len(foot) < 5 {
			foot = foot[len(foot)-1:]
		}
		visible = max(m.height-len(foot), 1)
	}
	return head, rows, foot, visible
}

func viewResults(m Model) string {
	head, rows, foot, visible := m.resultsLayout()
	from := min(m.scroll, len(rows))
	to := min(from+visible, len(rows))
	if len(rows) > visible {
		foot[len(foot)-1] += dimStyle.Render(fmt.Sprintf("  (%d-%d of %d)", from+1, to, len(rows)))
	}
	lines := append(append(append([]string{}, head...), rows[from:to]...), foot...)
	return strings.Join(lines, "\n")
}

// resultRecords returns what the table shows: the resolvers that passed, or, if
// the scan was stopped before any did, those that got furthest.
func (m Model) resultRecords() ([]scanner.IPRecord, string) {
	if len(m.report.Passed) > 0 {
		return m.report.Passed, greenStyle.Render(fmt.Sprintf("  ✔ %d resolvers passed all steps", len(m.report.Passed)))
	}
	if len(m.report.Partial) > 0 {
		return m.report.Partial, yellowStyle.Render("  Passed so far, but not fully tested:")
	}
	return nil, ""
}

func (m Model) resultsHead() []string {
	title := "  Results"
	if m.report.Interrupted {
		title = "  Results (scan stopped early)"
	}
	head := []string{"", titleStyle.Render(title) + "  " + dimStyle.Render(m.elapsed.Truncate(time.Millisecond).String())}
	head = append(append(head, m.noteLines()...), "")

	for _, step := range m.report.Steps {
		pct := 0
		if step.Tested > 0 {
			pct = step.Passed * 100 / step.Tested
		}
		icon, style := "✔", greenStyle
		if pct < 20 {
			icon, style = "✘", redStyle
		} else if pct < 50 {
			icon, style = "⚠", yellowStyle
		}
		head = append(head, fmt.Sprintf("  %s %-18s %s  %.1fs", style.Render(icon), step.Name,
			style.Render(fmt.Sprintf("%d/%d (%d%%)", step.Passed, step.Tested, pct)), step.Seconds))
		if diag := scanner.Diagnostic(step.Name); diag != "" && step.Passed == 0 {
			head = append(head, m.wrap(yellowStyle, "⚠ First failure: "+diag)...)
		}
	}
	head = append(head, m.problems()...)

	if m.report.Interrupted {
		text := "The scan was stopped before all resolvers were fully tested."
		if n := len(m.report.Partial); n > 0 {
			text += fmt.Sprintf(" %d passed some steps and are not counted as passed.", n)
		}
		head = append(append(head, ""), m.wrap(yellowStyle, "⚠ "+text)...)
	} else if m.err == nil && len(m.report.Passed) == 0 {
		head = append(head, "", redStyle.Render("  ✘ No resolvers passed all steps"))
	}
	return head
}

// metricColumns is the order of the table columns, most useful first. Columns
// that do not fit are left out; the JSON file has them all.
var metricColumns = []string{"e2e_ms", "resolve_ms", "ping_ms", "edns_max", "hijack"}

const metricWidth = 11

func (m Model) table(records []scanner.IPRecord) (header, rows []string) {
	width := m.width
	if width <= 0 {
		width = 100
	}
	addr := 15
	used := make(map[string]bool)
	for _, r := range records {
		addr = max(addr, len(r.IP))
		for k := range r.Metrics {
			used[k] = true
		}
	}
	addr = min(addr, max(width-9-metricWidth, 15)) // keep room for one metric

	var columns []string
	free := width - 9 - addr
	for _, k := range metricColumns {
		if used[k] && free >= metricWidth {
			columns = append(columns, k)
			free -= metricWidth
		}
	}

	line := fmt.Sprintf("  %-5s %-*s", "#", addr, "Resolver")
	for _, k := range columns {
		line += fmt.Sprintf(" %*s", metricWidth-1, k)
	}
	header = strings.Split(headerStyle.Render(line), "\n")

	for i, r := range records {
		name := r.IP
		if len(name) > addr {
			name = name[:addr-1] + "…"
		}
		row := fmt.Sprintf("  %-5d %-*s", i+1, addr, name)
		for _, k := range columns {
			value := "-"
			if v, ok := r.Metrics[k]; ok {
				value = formatMetric(v)
			}
			row += fmt.Sprintf(" %*s", metricWidth-1, value)
		}
		rows = append(rows, row)
	}
	return header, rows
}

func formatMetric(v float64) string {
	if v == float64(int(v)) {
		return fmt.Sprintf("%d", int(v))
	}
	return fmt.Sprintf("%.1f", v)
}
