package tui

import (
	"errors"
	"fmt"
	"os"
	"time"

	"github.com/SamNet-dev/findns/internal/scanner"
	"github.com/charmbracelet/bubbles/textinput"
	tea "github.com/charmbracelet/bubbletea"
)

type screen int

const (
	screenWelcome screen = iota
	screenInput
	screenConfig
	screenRunning
	screenResults
)

type Model struct {
	screen screen
	cursor int
	width  int
	height int
	err    error
	notes  []string // about the input or the scan, e.g. skipped lines

	start  Config // as given on the command line
	config Config // toggles and mode; the text fields are in configInputs

	// Welcome screen
	typingCLI bool
	cliInput  textinput.Model

	// Input screen
	ips       []string
	inputPath string // the file that ips came from, if any
	loading   bool
	prompt    inputID // inputCIDR or inputFile while the user types one
	textInput textinput.Model

	// Config screen
	configInputs []textinput.Model
	binaries     []string // status lines of the tunnel clients

	// Running screen
	steps      []stepProgress
	scan       *scanHandle
	scanStart  time.Time
	cancelling bool
	quitting   bool

	// Results screen
	report  scanner.ChainReport
	elapsed time.Duration
	saved   bool
	output  string // the JSON file of this scan
	scroll  int
}

func NewModel(cfg Config) Model {
	cfg.normalize()
	m := Model{start: cfg}
	m.setConfig(cfg)
	if cfg.DoH {
		m.cursor = welcomeDoH
	}
	if cfg.InputFile != "" {
		m.screen = screenInput
		m.cursor = 0
		m.loading = true
	}
	return m
}

func (m Model) Init() tea.Cmd {
	if m.loading {
		return loadFile(m.config.InputFile, m.config.IncludeFailed)
	}
	return nil
}

func (m Model) Update(msg tea.Msg) (tea.Model, tea.Cmd) {
	switch msg := msg.(type) {
	case tea.WindowSizeMsg:
		m.width, m.height = msg.Width, msg.Height
		m.resizeInputs()
		m.scroll = min(m.scroll, m.maxScroll())
		return m, nil
	case tea.KeyMsg:
		if m.screen != screenRunning {
			key := msg.String()
			if key == "ctrl+c" || key == "q" && !m.typing() {
				return m, tea.Quit
			}
		}
	}

	switch m.screen {
	case screenWelcome:
		return updateWelcome(m, msg)
	case screenInput:
		return updateInput(m, msg)
	case screenConfig:
		return updateConfig(m, msg)
	case screenRunning:
		return updateRunning(m, msg)
	case screenResults:
		return updateResults(m, msg)
	}
	return m, nil
}

// typing reports whether letters go to a text field.
func (m Model) typing() bool {
	return m.typingCLI || m.prompt != 0 || m.screen == screenConfig
}

func (m *Model) resizeInputs() {
	if m.width <= 0 {
		return
	}
	field := max(m.width-labelWidth-10, 10)
	for i := range m.configInputs {
		m.configInputs[i].Width = field
	}
	m.cliInput.Width = max(m.width-8, 10)
	m.textInput.Width = max(m.width-8, 10)
}

func (m *Model) newTextInput(placeholder string) textinput.Model {
	in := textinput.New()
	in.Placeholder = placeholder
	in.CharLimit = 4096
	in.Width = max(m.width-8, 10)
	if m.width <= 0 {
		in.Width = 70
	}
	in.Focus()
	return in
}

func (m Model) View() string {
	switch m.screen {
	case screenWelcome:
		return viewWelcome(m)
	case screenInput:
		return viewInput(m)
	case screenConfig:
		return viewConfig(m)
	case screenRunning:
		return viewRunning(m)
	case screenResults:
		return viewResults(m)
	}
	return ""
}

// Run starts the TUI.
func Run(cfg Config) error {
	if err := cfg.checkNumbers(); err != nil {
		return err
	}
	final, err := tea.NewProgram(NewModel(cfg), tea.WithAltScreen()).Run()

	// A signal, a crash or a second ctrl+c can end the program during a scan.
	// Stop the tunnel clients in any case: they would keep running without us.
	if m, ok := final.(Model); ok && m.scan != nil {
		m.scan.cancel()
		select {
		case <-m.scan.finished:
			if m.screen == screenRunning || m.quitting {
				m.scan.printOutcome()
			}
		case <-time.After(7 * time.Second):
			fmt.Fprintln(os.Stderr, "findns: the scan did not stop in time; results were not saved")
		}
	}
	if err != nil && !errors.Is(err, tea.ErrInterrupted) {
		return fmt.Errorf("TUI error: %w", err)
	}
	return nil
}
