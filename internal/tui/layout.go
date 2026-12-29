package tui

import (
	"strings"

	"github.com/charmbracelet/lipgloss"
)

// page fits a screen into the terminal: top and bottom stay in place and the
// body scrolls, so that the line with index focus is always visible.
func (m Model) page(top, body []string, focus int, bottom []string) string {
	if m.height > 0 {
		// A very small terminal has no room for headings.
		if m.height-len(top)-len(bottom) < 4 {
			top = nil
		}
		if room := m.height - 2; len(bottom) > room {
			bottom = bottom[:max(room, 0)]
		}
		body = window(body, focus, max(m.height-len(top)-len(bottom), 1))
	}
	lines := append(append(append([]string{}, top...), body...), bottom...)
	return strings.Join(lines, "\n")
}

// window returns the n lines around focus and marks where lines are hidden.
func window(lines []string, focus, n int) []string {
	if len(lines) <= n {
		return lines
	}
	start := min(max(focus-n/2, 0), len(lines)-n)
	out := append([]string{}, lines[start:start+n]...)
	if n >= 4 {
		if start > 0 {
			out[0] = dimStyle.Render("  ↑ more")
		}
		if start+n < len(lines) {
			out[n-1] = dimStyle.Render("  ↓ more")
		}
	}
	return out
}

// wrap renders text in a style, indented, over as many lines as it needs.
func (m Model) wrap(style lipgloss.Style, text string) []string {
	if m.width > 8 {
		text = lipgloss.NewStyle().Width(m.width - 4).Render(text)
	}
	var out []string
	for _, line := range strings.Split(text, "\n") {
		out = append(out, "  "+style.Render(strings.TrimRight(line, " ")))
	}
	return out
}

// problems renders the current error, if there is one, with a blank line before it.
func (m Model) problems() []string {
	if m.err == nil {
		return nil
	}
	return append([]string{""}, m.wrap(redStyle, "Error: "+m.err.Error())...)
}

func (m Model) noteLines() []string {
	var out []string
	for _, n := range m.notes {
		out = append(out, m.wrap(yellowStyle, "⚠ "+n)...)
	}
	return out
}
