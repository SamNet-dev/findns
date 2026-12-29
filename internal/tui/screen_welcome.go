package tui

import (
	"strings"

	tea "github.com/charmbracelet/bubbletea"
)

const (
	welcomeUDP = iota
	welcomeDoH
	welcomeCLI
)

var modeChoices = []string{
	"UDP Scan        Scan plain DNS resolvers (port 53)",
	"DoH Scan        Scan DNS-over-HTTPS resolvers (port 443)",
	"CLI Flags       Pre-fill config from command-line flags",
}

func updateWelcome(m Model, msg tea.Msg) (Model, tea.Cmd) {
	key, isKey := msg.(tea.KeyMsg)
	if m.typingCLI {
		if isKey {
			switch key.String() {
			case "enter":
				return applyFlagLine(m)
			case "esc":
				m.typingCLI = false
				m.err = nil
				return m, nil
			}
		}
		var cmd tea.Cmd
		m.cliInput, cmd = m.cliInput.Update(msg)
		return m, cmd
	}
	if !isKey {
		return m, nil
	}

	switch key.String() {
	case "up", "k":
		m.cursor = max(m.cursor-1, 0)
	case "down", "j":
		m.cursor = min(m.cursor+1, len(modeChoices)-1)
	case "enter":
		m.err = nil
		if m.cursor == welcomeCLI {
			m.typingCLI = true
			m.cliInput = m.newTextInput("--domain t.example.com --workers 100 --skip-ping")
			return m, m.cliInput.Cursor.BlinkCmd()
		}
		m.config.DoH = m.cursor == welcomeDoH
		m.screen = screenInput
		m.cursor = 0
	}
	return m, nil
}

func applyFlagLine(m Model) (Model, tea.Cmd) {
	cfg, err := parseFlagLine(m.start, m.cliInput.Value())
	if err != nil {
		m.err = err
		return m, nil
	}
	m.err = nil
	m.typingCLI = false
	m.setConfig(cfg)
	m.screen = screenInput
	m.cursor = 0
	if cfg.InputFile != "" {
		m.loading = true
		return m, loadFile(cfg.InputFile, cfg.IncludeFailed)
	}
	return m, nil
}

func viewWelcome(m Model) string {
	top := []string{
		"",
		titleStyle.Render("  findns") + "  " + dimStyle.Render("DNS Tunnel Resolver Scanner"),
		dimStyle.Render("  by Sam  •  github.com/SamNet-dev/findns"),
		"",
	}

	if m.typingCLI {
		body := []string{dimStyle.Render("  Enter flags (same as findns scan):"), "", "  " + m.cliInput.View()}
		body = append(body, "", dimStyle.Render("  Examples:"))
		for _, ex := range []string{
			"--domain t.example.com --workers 100 --skip-ping",
			"--doh --domain t.example.com --output results.json",
			"--domain t.example.com --pubkey <64 hex digits> -i resolvers.txt",
		} {
			body = append(body, dimStyle.Render("    "+ex))
		}
		return m.page(top, body, 2, append(m.problems(), "", dimStyle.Render("  enter confirm  esc cancel  ctrl+c quit")))
	}

	body := m.wrap(dimStyle, strings.Join([]string{
		"Finds DNS resolvers compatible with DNS tunneling (DNSTT/VayDNS/Slipstream).",
		"Tests: ping, resolve, NXDOMAIN hijack, EDNS payload, tunnel delegation, e2e.",
		"Supports UDP (port 53) and DoH (port 443) with live progress and ranked results.",
	}, "\n"))
	body = append(body, "", normalStyle.Render("  Select scan mode:"), "")
	focus := len(body) + m.cursor
	for i, choice := range modeChoices {
		if i == m.cursor {
			body = append(body, "  > "+selectedStyle.Render(choice))
		} else {
			body = append(body, "    "+normalStyle.Render(choice))
		}
	}
	return m.page(top, body, focus, []string{
		"",
		dimStyle.Render("  ↑/↓ navigate  enter select  q quit"),
		dimStyle.Render("  Full docs: README.md and GUIDE.md in the repo"),
	})
}
