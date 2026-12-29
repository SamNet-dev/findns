package tui

import (
	"context"
	"fmt"
	"os"
	"strings"
	"time"

	"github.com/SamNet-dev/findns/internal/scanner"
	tea "github.com/charmbracelet/bubbletea"
)

type stepProgress struct {
	name     string
	done     int
	total    int
	passed   int
	failed   int
	finished bool
}

// scanHandle is a scan that runs in the background.
type scanHandle struct {
	cancel   context.CancelFunc
	progress chan progressMsg
	finished chan struct{} // closed when the results are saved and outcome is set
	outcome  scanDoneMsg
	path     string
}

// printOutcome tells the user what became of a scan that ended with the TUI.
func (h *scanHandle) printOutcome() {
	switch o := h.outcome; {
	case o.err != nil:
		fmt.Fprintln(os.Stderr, "findns:", o.err)
	case o.saveErr != nil:
		fmt.Fprintln(os.Stderr, "findns: failed to save results:", o.saveErr)
	case o.saved:
		fmt.Fprintf(os.Stderr, "Scan stopped. Results so far are in %s (%d passed).\n", h.path, len(o.report.Passed))
	default:
		fmt.Fprintln(os.Stderr, "Scan stopped before any resolver was tested. Nothing was saved.")
	}
}

func launch(m Model, cfg Config, pipeline scanner.Pipeline, ipList string) (Model, tea.Cmd) {
	ctx, cancel := context.WithCancel(context.Background())
	h := &scanHandle{
		cancel:   cancel,
		progress: make(chan progressMsg, 200),
		finished: make(chan struct{}),
		path:     cfg.OutputFile,
	}

	m.steps = make([]stepProgress, len(pipeline.Steps))
	for i, s := range pipeline.Steps {
		m.steps[i].name = s.Name
	}
	if len(m.steps) > 0 {
		m.steps[0].total = len(m.ips)
	}
	m.screen = screenRunning
	m.cursor, m.scroll = 0, 0
	m.scan = h
	m.scanStart = time.Now()
	m.cancelling, m.quitting = false, false
	m.report, m.saved = scanner.ChainReport{}, false
	m.output = cfg.OutputFile
	m.notes = pipeline.Notes

	scanner.ResetDiagnostics()
	go h.run(ctx, m.ips, cfg, pipeline.Steps, ipList)
	return m, tea.Batch(next(h), tick(h))
}

func (h *scanHandle) run(ctx context.Context, ips []string, cfg Config, steps []scanner.Step, ipList string) {
	defer close(h.finished)
	defer close(h.progress)
	defer h.cancel()
	defer func() {
		if r := recover(); r != nil {
			h.outcome = scanDoneMsg{scan: h, err: fmt.Errorf("the scan crashed: %v", r)}
		}
	}()

	index := -1
	factory := func(string) scanner.ProgressFunc {
		index++
		i := index
		return func(done, total, passed, failed int) {
			msg := progressMsg{scan: h, stepIndex: i, done: done, total: total, passed: passed, failed: failed}
			if done == total { // the last update of a step must arrive
				select {
				case h.progress <- msg:
				case <-ctx.Done():
				}
				return
			}
			select {
			case h.progress <- msg:
			default: // the screen is behind; it does not need every update
			}
		}
	}

	start := time.Now()
	report := scanner.RunChain(ctx, ips, cfg.Workers, steps, factory, nil)
	report.Domain = cfg.Domain
	out := scanDoneMsg{scan: h, report: report, elapsed: time.Since(start)}
	// After a cancel at the very start there is nothing worth replacing the
	// results of an earlier scan with.
	if len(report.Steps) > 0 && report.Steps[0].Tested > 0 {
		out.saveErr = scanner.SaveScan(report, cfg.OutputFile, ipList)
		out.saved = out.saveErr == nil
	}
	h.outcome = out
}

// next waits for the next progress update, and after the last one for the outcome.
func next(h *scanHandle) tea.Cmd {
	return func() tea.Msg {
		if msg, ok := <-h.progress; ok {
			return msg
		}
		<-h.finished
		return h.outcome
	}
}

func tick(h *scanHandle) tea.Cmd {
	return tea.Tick(500*time.Millisecond, func(time.Time) tea.Msg { return tickMsg{h} })
}

func updateRunning(m Model, msg tea.Msg) (Model, tea.Cmd) {
	switch msg := msg.(type) {
	case progressMsg:
		if msg.scan != m.scan {
			return m, nil
		}
		if msg.stepIndex < len(m.steps) {
			steps := append([]stepProgress{}, m.steps...)
			for i := range steps[:msg.stepIndex] {
				steps[i].finished = true
			}
			s := &steps[msg.stepIndex]
			s.done, s.total, s.passed, s.failed = msg.done, msg.total, msg.passed, msg.failed
			s.finished = msg.done == msg.total
			m.steps = steps
		}
		return m, next(m.scan)

	case scanDoneMsg:
		if msg.scan != m.scan {
			return m, nil
		}
		m.report, m.elapsed, m.saved = msg.report, msg.elapsed, msg.saved
		m.err = msg.err
		if msg.saveErr != nil {
			m.err = fmt.Errorf("failed to save results: %w", msg.saveErr)
		}
		m.screen = screenResults
		m.scroll = 0
		if m.quitting {
			return m, tea.Quit
		}
		return m, nil

	case tickMsg:
		if msg.scan != m.scan {
			return m, nil
		}
		return m, tick(m.scan)

	case tea.KeyMsg:
		switch msg.String() {
		case "ctrl+c":
			if m.quitting {
				return m, tea.Quit // Run still stops the tunnel clients
			}
			m.quitting = true
		case "q", "esc":
		default:
			return m, nil
		}
		m.cancelling = true
		m.scan.cancel()
	}
	return m, nil
}

func viewRunning(m Model) string {
	title := titleStyle.Render("  Scanning...")
	if m.cancelling {
		title = yellowStyle.Render("  Cancelling...")
	}
	top := []string{"", title + "  " + dimStyle.Render(time.Since(m.scanStart).Truncate(time.Second).String())}
	top = append(append(top, m.noteLines()...), "")

	var body []string
	focus := 0
	for i, step := range m.steps {
		icon := dimStyle.Render("○")
		switch {
		case step.finished && step.passed > 0:
			icon = greenStyle.Render("✔")
		case step.finished:
			icon = redStyle.Render("✘")
		case step.total > 0:
			icon = yellowStyle.Render("◉")
		}
		if step.total > 0 {
			focus = i
		}
		pct := 0
		if step.total > 0 {
			pct = step.done * 100 / step.total
		}
		body = append(body, fmt.Sprintf("  %s %-18s %s  %d/%d  %s  %s", icon, step.name, progressBar(pct, 20), step.done, step.total,
			greenStyle.Render(fmt.Sprintf("%d✔", step.passed)), redStyle.Render(fmt.Sprintf("%d✘", step.failed))))
	}

	hint := dimStyle.Render("  q cancel  ctrl+c quit")
	if m.cancelling {
		hint = yellowStyle.Render("  Stopping the running tests and saving what is done...")
	}
	return m.page(top, body, focus, []string{"", hint})
}

func progressBar(pct, width int) string {
	filled := min(max(pct*width/100, 0), width)
	return strings.Repeat("█", filled) + strings.Repeat("░", width-filled)
}
