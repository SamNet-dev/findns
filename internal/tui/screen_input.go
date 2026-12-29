package tui

import (
	"errors"
	"fmt"
	"net"
	"strings"

	"github.com/SamNet-dev/findns/internal/data"
	"github.com/SamNet-dev/findns/internal/scanner"
	tea "github.com/charmbracelet/bubbletea"
)

type inputID int

const (
	inputResolvers inputID = iota + 1
	inputCIDRLight
	inputCIDRMedium
	inputCIDRFull
	inputCombinedLight
	inputCombinedMedium
	inputCIDR
	inputDoH
	inputFile
)

type inputOption struct {
	id    inputID
	label string
	desc  string
	group string // section header, on the first item of a group
}

var udpInputs = []inputOption{
	{inputResolvers, "Known resolvers", "7,854 pre-verified Iranian DNS resolvers", "Bundled lists (embedded in binary)"},
	{inputCIDRLight, "CIDR scan — light", "~19K IPs  (10 random samples per CIDR)", "Iranian IP range scan (1,919 CIDR blocks)"},
	{inputCIDRMedium, "CIDR scan — medium", "~96K IPs  (50 random samples per CIDR)", ""},
	{inputCIDRFull, "CIDR scan — full", "~10.8M IPs  (very slow, needs over 1 GB of memory)", ""},
	{inputCombinedLight, "Combined — light", "Resolvers + CIDR light  (~27K IPs)", "Combined (resolvers + CIDR samples, deduplicated)"},
	{inputCombinedMedium, "Combined — medium", "Resolvers + CIDR medium  (~104K IPs)", ""},
	{inputCIDR, "Custom CIDR", "Enter a CIDR range to scan (e.g. 5.52.0.0/16)", "Custom"},
	{inputFile, "Custom file", "Load IPs from a text file or JSON report", ""},
}

// The bundled lists hold IP addresses, which are useless in DoH mode.
var dohInputs = []inputOption{
	{inputDoH, "Known DoH servers", fmt.Sprintf("%d public DoH servers", len(scanner.WellKnownDoH)), "Built-in list"},
	{inputFile, "Custom file", "Load https:// URLs from a text file or JSON report", "Custom"},
}

func (m Model) inputOptions() []inputOption {
	if m.config.DoH {
		return dohInputs
	}
	return udpInputs
}

func updateInput(m Model, msg tea.Msg) (Model, tea.Cmd) {
	if msg, ok := msg.(inputLoadedMsg); ok {
		return inputLoaded(m, msg)
	}
	key, isKey := msg.(tea.KeyMsg)
	if m.loading {
		return m, nil
	}

	if m.prompt != 0 {
		if isKey {
			switch key.String() {
			case "enter":
				value := m.textInput.Value()
				if strings.TrimSpace(value) == "" {
					return m, nil
				}
				m.err = nil
				m.loading = true
				if m.prompt == inputCIDR {
					return m, loadRanges(value)
				}
				return m, loadFile(cleanPath(value), m.config.IncludeFailed)
			case "esc":
				m.prompt = 0
				m.err = nil
				return m, nil
			}
		}
		var cmd tea.Cmd
		m.textInput, cmd = m.textInput.Update(msg)
		return m, cmd
	}
	if !isKey {
		return m, nil
	}

	options := m.inputOptions()
	switch key.String() {
	case "up", "k":
		m.cursor = max(m.cursor-1, 0)
	case "down", "j":
		m.cursor = min(m.cursor+1, len(options)-1)
	case "enter":
		m.err = nil
		id := options[m.cursor].id
		switch id {
		case inputCIDR:
			m.prompt = id
			m.textInput = m.newTextInput("5.52.0.0/16")
			return m, m.textInput.Cursor.BlinkCmd()
		case inputFile:
			m.prompt = id
			m.textInput = m.newTextInput("path/to/resolvers.txt")
			return m, m.textInput.Cursor.BlinkCmd()
		}
		m.loading = true
		return m, loadBuiltIn(id)
	case "backspace", "left", "esc":
		m.screen = screenWelcome
		m.cursor = welcomeUDP
		if m.config.DoH {
			m.cursor = welcomeDoH
		}
		m.err = nil
	}
	return m, nil
}

func inputLoaded(m Model, msg inputLoadedMsg) (Model, tea.Cmd) {
	m.loading = false
	if msg.err != nil {
		m.err = msg.err // a typed path stays on screen, so it can be corrected
		return m, nil
	}
	in := msg.input
	in.Only(m.config.DoH)
	if len(in.Entries) == 0 {
		m.err = errors.New(strings.Join(append([]string{"no usable resolvers in this input"}, in.Notes...), "\n"))
		return m, nil
	}
	m.ips, m.notes, m.inputPath = in.Entries, in.Notes, msg.path
	m.prompt = 0
	m.err = nil
	return m, m.openConfig()
}

func viewInput(m Model) string {
	mode := "UDP"
	if m.config.DoH {
		mode = "DoH"
	}
	top := []string{"", titleStyle.Render("  Select Input") + "  " + dimStyle.Render("Mode: "+mode), ""}

	if m.loading {
		return m.page(top, []string{dimStyle.Render("  Loading resolvers...")}, 0, []string{"", dimStyle.Render("  ctrl+c quit")})
	}
	if m.prompt != 0 {
		title := "  Enter file path:"
		if m.prompt == inputCIDR {
			title = "  Enter one or more CIDR ranges:"
		}
		body := []string{dimStyle.Render(title), "", "  " + m.textInput.View()}
		return m.page(top, body, 2, append(m.problems(), "", dimStyle.Render("  enter confirm  esc cancel  ctrl+c quit")))
	}

	var body []string
	focus := 0
	for i, opt := range m.inputOptions() {
		if opt.group != "" {
			if i > 0 {
				body = append(body, "")
			}
			body = append(body, dimStyle.Render("  — "+opt.group))
		}
		label := fmt.Sprintf("%-22s  ", opt.label)
		if i == m.cursor {
			focus = len(body)
			body = append(body, "  > "+selectedStyle.Render(label)+normalStyle.Render(opt.desc))
		} else {
			body = append(body, "    "+normalStyle.Render(label)+dimStyle.Render(opt.desc))
		}
	}
	return m.page(top, body, focus, append(m.problems(),
		"", dimStyle.Render("  ↑/↓ navigate  enter select  esc back  q quit")))
}

// Commands

func loadFile(path string, includeFailed bool) tea.Cmd {
	return func() tea.Msg {
		in, err := scanner.LoadInput(path, includeFailed)
		return inputLoadedMsg{input: in, path: path, err: err}
	}
}

func loadBuiltIn(id inputID) tea.Cmd {
	return func() tea.Msg {
		entries, err := builtIn(id)
		return inputLoadedMsg{input: scanner.Input{Entries: entries}, err: err}
	}
}

func builtIn(id inputID) ([]string, error) {
	var resolvers []string
	switch id {
	case inputDoH:
		return append([]string{}, scanner.WellKnownDoH...), nil
	case inputResolvers, inputCombinedLight, inputCombinedMedium:
		ips, err := data.IRResolvers()
		if err != nil || id == inputResolvers {
			return ips, err
		}
		resolvers = ips
	}

	samples := 0 // all
	switch id {
	case inputCIDRLight, inputCombinedLight:
		samples = 10
	case inputCIDRMedium, inputCombinedMedium:
		samples = 50
	}
	cidrs, err := data.IRCIDRs()
	if err != nil {
		return nil, err
	}
	ips, err := data.ExpandCIDRsSampled(cidrs, samples)
	if err != nil || resolvers == nil {
		return ips, err
	}
	return dedupe(append(resolvers, ips...)), nil
}

func dedupe(ips []string) []string {
	seen := make(map[string]struct{}, len(ips))
	out := ips[:0]
	for _, ip := range ips {
		if _, ok := seen[ip]; !ok {
			seen[ip] = struct{}{}
			out = append(out, ip)
		}
	}
	return out
}

const maxCustomIPs = 1_000_000

// loadRanges expands typed CIDR ranges. A plain IP counts as a range of one.
func loadRanges(text string) tea.Cmd {
	return func() tea.Msg {
		fields := strings.FieldsFunc(text, func(r rune) bool { return strings.ContainsRune(" \t,;", r) })
		for i, f := range fields {
			ip := net.ParseIP(f)
			if !strings.Contains(f, "/") && ip != nil {
				fields[i] = f + "/32"
			} else if ip, _, _ = net.ParseCIDR(f); ip == nil {
				return inputLoadedMsg{err: fmt.Errorf("%q is not a CIDR range; it should look like 5.52.0.0/16", f)}
			}
			if ip.To4() == nil {
				return inputLoadedMsg{err: fmt.Errorf("%s is IPv6; only IPv4 ranges can be scanned", f)}
			}
		}
		total, err := data.TotalUsableIPs(fields)
		if err == nil && total > maxCustomIPs {
			err = fmt.Errorf("that is %d IPs (at most %d); use a smaller range or a bundled CIDR scan", total, maxCustomIPs)
		}
		if err != nil {
			return inputLoadedMsg{err: err}
		}
		ips, err := data.ExpandCIDRsSampled(fields, 0)
		return inputLoadedMsg{input: scanner.Input{Entries: dedupe(ips)}, err: err}
	}
}
