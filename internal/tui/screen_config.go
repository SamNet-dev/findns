package tui

import (
	"errors"
	"fmt"
	"runtime"
	"strconv"
	"strings"

	"github.com/SamNet-dev/findns/internal/binutil"
	"github.com/SamNet-dev/findns/internal/scanner"
	"github.com/charmbracelet/bubbles/textinput"
	tea "github.com/charmbracelet/bubbletea"
	"github.com/charmbracelet/lipgloss"
)

// Indices of the text fields in Model.configInputs.
const (
	txtDomain = iota
	txtPubkey
	txtCert
	txtOutput
	txtWorkers
	txtTimeout
	txtCount
	txtEDNSSize
	txtQuerySize
	txtE2ETimeout
	numTextInputs

	noText = -1 // for toggles and the button
)

type fieldID int

const (
	fDomain fieldID = iota
	fOutput
	fWorkers
	fTimeout
	fCount
	fSkipPing
	fSkipNXD
	fEDNS
	fEDNSSize
	fE2E
	fVaydns
	fPubkey
	fCert
	fQuerySize
	fE2ETimeout
	fStart
)

type fieldDef struct {
	id     fieldID
	label  string
	group  string // section header, on the first field of a group
	help   string
	txtIdx int
}

var allFields = []fieldDef{
	{fDomain, "Domain", "Tunnel", "Your tunnel domain (e.g. t.example.com). Leave empty for basic resolver testing.", txtDomain},
	{fOutput, "Output", "General", "Where to save results. JSON format with all metrics and rankings.", txtOutput},
	{fWorkers, "Workers", "", "Number of concurrent workers. Higher = faster but more network load.", txtWorkers},
	{fTimeout, "Timeout (s)", "", "Seconds to wait per resolver per check before marking it as failed.", txtTimeout},
	{fCount, "Count", "", "Number of attempts per resolver. Higher = more accurate but slower.", txtCount},
	{fSkipPing, "Skip Ping", "Options", "Skip ICMP ping step. Useful if your network blocks outbound ping.", noText},
	{fSkipNXD, "Skip NXDOMAIN", "", "Skip NXDOMAIN hijack detection. Checks if resolver fakes responses.", noText},
	{fEDNS, "EDNS Check", "", "Test EDNS0 payload size support. Important for DNS tunneling throughput. Needs a domain.", noText},
	{fEDNSSize, "EDNS Size", "", "EDNS0 UDP payload size in bytes. Larger = better throughput, lower if fragmented.", txtEDNSSize},
	{fE2E, "E2E Testing", "E2E (end-to-end tunnel test)", "Enable end-to-end tunnel tests. Requires tunnel client binaries and a domain.", noText},
	{fVaydns, "VayDNS server", "", "Turn on if your server runs VayDNS. The test then uses vaydns-client instead of dnstt-client.", noText},
	{fPubkey, "Pubkey", "", "Public key of the dnstt or VayDNS server: 64 hex digits from server.pub.", txtPubkey},
	{fCert, "Cert", "", "Path to slipstream TLS cert. Requires slipstream-client.", txtCert},
	{fQuerySize, "Query Size", "", "Cap upstream DNS query payload size (dnstt -mtu). Default 50 works best on filtered networks. Use 0 for max.", txtQuerySize},
	{fE2ETimeout, "E2E Timeout (s)", "", "Seconds to wait for each e2e tunnel connectivity test.", txtE2ETimeout},
	{fStart, "Start Scan", "", "Run the scan with the settings above.", noText},
}

// shown reports whether a field has a use with the current settings. A field that
// is not usable but was set with a flag stays visible, so that the user can see
// what the error at the start is about.
func (m Model) shown(id fieldID) bool {
	c := m.config
	switch id {
	case fSkipPing, fSkipNXD, fEDNSSize:
		return !c.DoH
	case fEDNS:
		return !c.DoH || c.EDNS
	case fVaydns, fPubkey, fE2ETimeout:
		return c.E2E
	case fQuerySize:
		return c.E2E && !c.Vaydns
	case fCert: // slipstream-client has no DoH mode and no Windows build
		return c.E2E && (!c.DoH && runtime.GOOS != "windows" || m.text(txtCert) != "")
	}
	return true
}

func (m Model) visibleFields() []fieldDef {
	var out []fieldDef
	for _, f := range allFields {
		if m.shown(f.id) {
			out = append(out, f)
		}
	}
	return out
}

func (m Model) currentField() fieldDef {
	fields := m.visibleFields()
	return fields[min(max(m.cursor, 0), len(fields)-1)]
}

func (m Model) text(idx int) string {
	return strings.TrimSpace(m.configInputs[idx].Value())
}

// toggle returns the setting behind a toggle field, or nil for other fields.
func (c *Config) toggle(id fieldID) *bool {
	switch id {
	case fSkipPing:
		return &c.SkipPing
	case fSkipNXD:
		return &c.SkipNXDomain
	case fEDNS:
		return &c.EDNS
	case fE2E:
		return &c.E2E
	case fVaydns:
		return &c.Vaydns
	}
	return nil
}

// numbers lists the numeric settings with their fields.
func (c *Config) numbers() []struct {
	idx  int
	name string
	val  *int
} {
	return []struct {
		idx  int
		name string
		val  *int
	}{
		{txtWorkers, "Workers", &c.Workers},
		{txtTimeout, "Timeout", &c.Timeout},
		{txtCount, "Count", &c.Count},
		{txtEDNSSize, "EDNS Size", &c.EDNSSize},
		{txtQuerySize, "Query Size", &c.QuerySize},
		{txtE2ETimeout, "E2E Timeout", &c.E2ETimeout},
	}
}

// setConfig replaces all settings and fills the fields with them.
func (m *Model) setConfig(cfg Config) {
	m.config = cfg
	m.configInputs = make([]textinput.Model, numTextInputs)
	for i := range m.configInputs {
		in := textinput.New()
		in.CharLimit = 10
		m.configInputs[i] = in
	}
	setText := func(idx int, placeholder, value string) {
		m.configInputs[idx].Placeholder = placeholder
		m.configInputs[idx].CharLimit = 4096
		m.configInputs[idx].SetValue(value)
	}
	setText(txtDomain, "t.example.com", cfg.Domain)
	setText(txtPubkey, "64 hex digits", cfg.Pubkey)
	setText(txtCert, "cert path", cfg.Cert)
	setText(txtOutput, defaultOutput, cfg.OutputFile)
	for _, n := range cfg.numbers() {
		m.configInputs[n.idx].SetValue(strconv.Itoa(*n.val))
	}
	m.resizeInputs()
}

// openConfig shows the config screen with the cursor on the first field.
func (m *Model) openConfig() tea.Cmd {
	m.screen = screenConfig
	m.cursor = 0
	m.findBinaries()
	return m.focusField()
}

func (m *Model) focusField() tea.Cmd {
	for i := range m.configInputs {
		m.configInputs[i].Blur()
	}
	if idx := m.currentField().txtIdx; idx != noText {
		return m.configInputs[idx].Focus()
	}
	return nil
}

func updateConfig(m Model, msg tea.Msg) (Model, tea.Cmd) {
	field := m.currentField()
	toggle := m.config.toggle(field.id)

	if key, ok := msg.(tea.KeyMsg); ok {
		n := len(m.visibleFields())
		switch key.String() {
		case "tab", "down":
			m.cursor = (m.cursor + 1) % n
			return m, m.focusField()
		case "shift+tab", "up":
			m.cursor = (m.cursor + n - 1) % n
			return m, m.focusField()
		case "esc":
			m.screen = screenInput
			m.cursor = 0
			m.err = nil
			return m, nil
		case "enter", " ":
			if field.id == fStart {
				if key.String() == "enter" {
					return startScan(m)
				}
				return m, nil
			}
			if toggle != nil {
				*toggle = !*toggle
				m.findBinaries()
				return m, nil
			}
			if key.String() == "enter" {
				m.cursor = (m.cursor + 1) % n
				return m, m.focusField()
			}
		}
	}

	if field.txtIdx == noText {
		return m, nil
	}
	var cmd tea.Cmd
	m.configInputs[field.txtIdx], cmd = m.configInputs[field.txtIdx].Update(msg)
	return m, cmd
}

// readConfig combines the fields and toggles into the settings for a scan.
func (m Model) readConfig() (Config, error) {
	cfg := m.config
	cfg.Domain = m.text(txtDomain)
	cfg.Pubkey = m.text(txtPubkey)
	cfg.Cert = cleanPath(m.text(txtCert))
	if cfg.OutputFile = cleanPath(m.text(txtOutput)); cfg.OutputFile == "" {
		cfg.OutputFile = defaultOutput
	}

	var errs []error
	for _, n := range cfg.numbers() {
		v, err := strconv.Atoi(m.text(n.idx))
		if err != nil {
			errs = append(errs, fmt.Errorf("%s: %q is not a whole number", n.name, m.text(n.idx)))
			continue
		}
		*n.val = v
	}
	if !cfg.E2E {
		cfg.Pubkey, cfg.Cert, cfg.Vaydns = "", "", false
	} else if cfg.Pubkey == "" && cfg.Cert == "" {
		errs = append(errs, errors.New("the e2e test needs a public key or a certificate; fill one in or turn E2E Testing off"))
	}
	return cfg, errors.Join(errs...)
}

// startScan checks all settings before the scan, and stays on the config screen
// if something is wrong.
func startScan(m Model) (Model, tea.Cmd) {
	m.err = nil
	cfg, err := m.readConfig()
	if err != nil {
		m.err = err
		return m, nil
	}
	pipeline, err := cfg.Build()
	if err != nil {
		m.err = err
		return m, nil
	}
	ipList := scanner.DefaultIPListPath(cfg.OutputFile)
	for _, path := range []string{cfg.OutputFile, ipList} {
		if scanner.SameFile(path, m.inputPath) {
			m.err = fmt.Errorf("the scan would overwrite its own input file %s; choose another output file", path)
			return m, nil
		}
		if err := scanner.CheckWritable(path); err != nil {
			m.err = fmt.Errorf("cannot save results: %w", err)
			return m, nil
		}
	}
	return launch(m, cfg, pipeline, ipList)
}

func viewConfig(m Model) string {
	mode := "UDP"
	if m.config.DoH {
		mode = "DoH"
	}
	top := []string{
		"",
		titleStyle.Render("  Scan Configuration"),
		dimStyle.Render(fmt.Sprintf("  %d resolvers loaded  •  Mode: %s", len(m.ips), mode)),
	}
	top = append(append(top, m.noteLines()...), "")

	var body []string
	focus := 0
	for i, fd := range m.visibleFields() {
		if fd.group != "" {
			if i > 0 {
				body = append(body, "")
			}
			body = append(body, dimStyle.Render("  — "+fd.group))
		}
		selected := i == m.cursor
		cursor, lStyle := "  ", labelStyle
		if selected {
			cursor, lStyle = "> ", labelStyle.Foreground(lipgloss.Color("14"))
		}
		var value string
		switch {
		case fd.id == fStart:
			body = append(body, "")
			lStyle = dimStyle
			fd.label = "[ Start Scan ]"
			if selected {
				lStyle, fd.label = buttonStyle, "Start Scan"
			}
		case fd.txtIdx != noText:
			value = " " + m.configInputs[fd.txtIdx].View()
		default:
			value = " " + toggleView(*m.config.toggle(fd.id))
		}
		if selected {
			focus = len(body)
		}
		body = append(body, "  "+cursor+lStyle.Render(fd.label)+value)
		if fd.id == fE2E && m.config.E2E {
			body = append(body, m.binaries...)
		}
	}

	bottom := append([]string{""}, m.wrap(dimStyle, m.currentField().help)...)
	bottom = append(bottom, m.problems()...)
	bottom = append(bottom, "", dimStyle.Render("  ↑/↓ navigate  space toggle  enter confirm  esc back  ctrl+c quit"))
	return m.page(top, body, focus, bottom)
}

// findBinaries looks for the tunnel clients that the e2e section can use.
func (m *Model) findBinaries() {
	m.binaries = nil
	if !m.config.E2E {
		return
	}
	names := []string{"dnstt-client"}
	if m.config.Vaydns {
		names[0] = "vaydns-client"
	}
	if m.shown(fCert) {
		names = append(names, "slipstream-client")
	}
	for _, name := range names {
		line := "      " + redStyle.Render("✘") + "  " + dimStyle.Render(name+" not found")
		if path, err := binutil.Find(name); err == nil {
			line = "      " + greenStyle.Render("✔") + "  " + dimStyle.Render(name+" → "+path)
		}
		m.binaries = append(m.binaries, line)
	}
}

func toggleView(v bool) string {
	if v {
		return greenStyle.Render("[x]")
	}
	return dimStyle.Render("[ ]")
}
