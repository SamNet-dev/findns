package tui

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/SamNet-dev/findns/internal/scanner"
	tea "github.com/charmbracelet/bubbletea"
	"github.com/charmbracelet/lipgloss"
)

var testKey = strings.Repeat("ab", 32)

// ui drives a Model the way the Bubble Tea runtime does.
type ui struct {
	t    *testing.T
	m    Model
	msgs chan tea.Msg
	quit bool
}

func newUI(t *testing.T, cfg Config, w, h int) *ui {
	u := &ui{t: t, m: NewModel(cfg), msgs: make(chan tea.Msg, 1000)}
	u.exec(u.m.Init())
	u.send(tea.WindowSizeMsg{Width: w, Height: h})
	return u
}

func (u *ui) exec(cmd tea.Cmd) {
	if cmd == nil {
		return
	}
	go func() {
		switch msg := cmd().(type) {
		case nil:
		case tea.BatchMsg:
			for _, c := range msg {
				u.exec(c)
			}
		default:
			u.msgs <- msg
		}
	}()
}

func (u *ui) send(msg tea.Msg) {
	u.t.Helper()
	if _, ok := msg.(tea.QuitMsg); ok {
		u.quit = true
		return
	}
	next, cmd := u.m.Update(msg)
	u.m = next.(Model)
	u.exec(cmd)
	u.checkFits()
}

// checkFits fails if the view is taller than the terminal: Bubble Tea would cut
// off the top without a word.
func (u *ui) checkFits() {
	u.t.Helper()
	if n := lipgloss.Height(u.m.View()); u.m.height > 0 && n > u.m.height {
		u.t.Fatalf("screen %d needs %d lines, terminal has %d:\n%s", u.m.screen, n, u.m.height, u.m.View())
	}
}

func (u *ui) until(what string, cond func() bool) {
	u.t.Helper()
	timeout := time.After(10 * time.Second)
	for !cond() {
		select {
		case msg := <-u.msgs:
			u.send(msg)
		case <-timeout:
			u.t.Fatalf("timeout waiting for %s; screen:\n%s", what, u.m.View())
		}
	}
}

var keys = map[string]tea.KeyType{
	"enter": tea.KeyEnter, "esc": tea.KeyEsc, "up": tea.KeyUp, "down": tea.KeyDown, "tab": tea.KeyTab, "end": tea.KeyEnd,
	"home": tea.KeyHome, "shift+tab": tea.KeyShiftTab, "backspace": tea.KeyBackspace, "ctrl+c": tea.KeyCtrlC, "pgdown": tea.KeyPgDown, "pgup": tea.KeyPgUp, "space": tea.KeySpace,
}

func (u *ui) press(names ...string) {
	u.t.Helper()
	for _, name := range names {
		msg := tea.KeyMsg{Type: tea.KeyRunes, Runes: []rune(name)}
		if k, ok := keys[name]; ok {
			msg = tea.KeyMsg{Type: k}
			if name == "space" {
				msg.Runes = []rune(" ")
			}
		}
		u.send(msg)
	}
}

func (u *ui) typeText(s string) {
	u.t.Helper()
	for _, r := range s {
		u.send(tea.KeyMsg{Type: tea.KeyRunes, Runes: []rune{r}})
	}
}

func (u *ui) wantView(parts ...string) {
	u.t.Helper()
	view := strings.Join(strings.Fields(u.m.View()), " ")
	for _, p := range parts {
		if !strings.Contains(view, p) {
			u.t.Fatalf("view does not contain %q:\n%s", p, u.m.View())
		}
	}
}

// field moves the cursor of the config screen to a field.
func (u *ui) field(id fieldID) {
	u.t.Helper()
	for range numTextInputs * 2 {
		if u.m.currentField().id == id {
			return
		}
		u.press("down")
	}
	u.t.Fatalf("field %d is not visible", id)
}

func (u *ui) setField(id fieldID, value string) {
	u.t.Helper()
	u.field(id)
	for u.m.configInputs[u.m.currentField().txtIdx].Value() != "" {
		u.press("backspace")
	}
	u.typeText(value)
}

func writeTemp(t *testing.T, name, content string) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), name)
	if err := os.WriteFile(path, []byte(content), 0o644); err != nil {
		t.Fatal(err)
	}
	return path
}

// configUI returns a UI on the config screen with three resolvers loaded.
func configUI(t *testing.T, w, h int, change func(*Config)) *ui {
	t.Helper()
	cfg := DefaultConfig()
	cfg.InputFile = writeTemp(t, "in.txt", "127.0.0.1\n127.0.0.2\n127.0.0.3\n")
	cfg.OutputFile = filepath.Join(t.TempDir(), "out.json")
	if change != nil {
		change(&cfg)
	}
	u := newUI(t, cfg, w, h)
	u.until("config screen", func() bool { return !u.m.loading })
	if u.m.screen != screenConfig {
		t.Fatalf("not on the config screen:\n%s", u.m.View())
	}
	return u
}

// run starts a scan with fake steps on the resolvers of u.
func (u *ui) run(steps ...scanner.Step) Config {
	u.t.Helper()
	cfg, err := u.m.readConfig()
	if err != nil {
		u.t.Fatal(err)
	}
	var cmd tea.Cmd
	u.m, cmd = launch(u.m, cfg, scanner.Pipeline{Steps: steps}, scanner.DefaultIPListPath(cfg.OutputFile))
	u.t.Cleanup(u.m.scan.cancel)
	u.exec(cmd)
	u.checkFits()
	return cfg
}

func step(name, metric string, check func(ctx context.Context, ip string) (bool, float64)) scanner.Step {
	return scanner.Step{Name: name, SortBy: metric, Timeout: time.Second, Check: func(ctx context.Context, ip string, _ time.Duration) (bool, scanner.Metrics) {
		ok, v := check(ctx, ip)
		return ok, scanner.Metrics{metric: v}
	}}
}

func passAll(context.Context, string) (bool, float64) { return true, 5 }

func block(ctx context.Context, _ string) (bool, float64) { <-ctx.Done(); return false, 0 }

func readReport(t *testing.T, path string) (r scanner.ChainReport) {
	t.Helper()
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if err := json.Unmarshal(raw, &r); err != nil {
		t.Fatal(err)
	}
	return r
}

func TestEveryScreenFitsSmallTerminals(t *testing.T) {
	for _, size := range [][2]int{{80, 24}, {60, 15}, {40, 10}, {200, 50}} {
		t.Run(fmt.Sprintf("%dx%d", size[0], size[1]), func(t *testing.T) {
			u := newUI(t, DefaultConfig(), size[0], size[1])
			u.press("down", "down", "enter")
			u.typeText("--nope")
			u.press("enter")
			u.wantView("unknown flag")
			u.press("esc", "up", "up", "enter")
			for _, opt := range udpInputs {
				u.wantView("> " + strings.Join(strings.Fields(opt.label), " "))
				u.press("down")
			}

			u = configUI(t, size[0], size[1], func(c *Config) { c.E2E = true })
			for _, f := range u.m.visibleFields() {
				label := f.label
				if f.id != fStart {
					label = "> " + label
				}
				u.wantView(label)
				u.press("down")
			}
			u.field(fStart)
			u.press("enter") // e2e without a key
			u.wantView("Error:", "Start Scan")
		})
	}
}

func TestStartFlags(t *testing.T) {
	cfg := DefaultConfig()
	cfg.DoH = true
	u := newUI(t, cfg, 80, 24)
	u.press("enter")
	u.wantView("Mode: DoH", "Known DoH servers")

	u = configUI(t, 80, 50, func(c *Config) { c.Pubkey = testKey; c.Domain = "t.example.com" })
	if !u.m.config.E2E || u.m.text(txtPubkey) != testKey || u.m.text(txtQuerySize) != "50" {
		t.Errorf("E2E=%v pubkey=%q query size=%q", u.m.config.E2E, u.m.text(txtPubkey), u.m.text(txtQuerySize))
	}
	if len(u.m.ips) != 3 {
		t.Errorf("-i loaded %d resolvers, want 3", len(u.m.ips))
	}
}

func TestMissingInputFile(t *testing.T) {
	cfg := DefaultConfig()
	cfg.InputFile = "/no/such/file"
	u := newUI(t, cfg, 80, 24)
	u.until("load", func() bool { return !u.m.loading })
	if u.m.screen != screenInput {
		t.Fatalf("screen %d", u.m.screen)
	}
	u.wantView("Error:", "/no/such/file")
}

func TestFlagLine(t *testing.T) {
	base := DefaultConfig()
	good := map[string]func(Config) bool{
		"--domain=t.x.com":                       func(c Config) bool { return c.Domain == "t.x.com" },
		"findns scan --domain t.x.com -t 7":      func(c Config) bool { return c.Domain == "t.x.com" && c.Timeout == 7 },
		"./findns.exe tui --doh":                 func(c Config) bool { return c.DoH },
		"--pubkey " + testKey:                    func(c Config) bool { return c.E2E && c.Pubkey == testKey },
		"--vaydns":                               func(c Config) bool { return c.E2E && c.Vaydns },
		"--query-size 0 --edns-size 900":         func(c Config) bool { return c.QuerySize == 0 && c.EDNSSize == 900 },
		`-o "my results.json" -i 'C:\a b\x.txt'`: func(c Config) bool { return c.OutputFile == "my results.json" && c.InputFile == `C:\a b\x.txt` },
		"":                                       func(c Config) bool { return c == base },
	}
	for line, check := range good {
		if cfg, err := parseFlagLine(base, line); err != nil || !check(cfg) {
			t.Errorf("%q: %+v, %v", line, cfg, err)
		}
	}
	for _, line := range []string{
		"--domian x", "--workers 0", "--workers -5", "--workers abc", "--count 0", "--timeout 0", "--e2e-timeout -1",
		"--edns-size 99999", "--query-size -1", "list.txt", `--domain "x`, "--domain", "--help",
	} {
		if cfg, err := parseFlagLine(base, line); err == nil || cfg != base {
			t.Errorf("%q was accepted: %+v", line, cfg)
		}
	}
}

func TestFlagBoxStartsFresh(t *testing.T) {
	u := newUI(t, DefaultConfig(), 80, 24)
	u.press("down", "enter", "esc") // choose DoH, go back
	u.press("down", "enter")
	u.typeText("--domain t.example.com")
	u.press("enter")
	if u.m.config.DoH {
		t.Error("DoH from an earlier choice survived")
	}
	u.press("esc")
	if u.m.screen != screenWelcome {
		t.Error("esc did not go back")
	}
}

func TestInputs(t *testing.T) {
	for opt, want := range map[inputID]int{inputResolvers: 7854, inputDoH: len(scanner.WellKnownDoH)} {
		if ips, err := builtIn(opt); err != nil || len(ips) != want {
			t.Errorf("input %d: %d entries, %v; want %d", opt, len(ips), err, want)
		}
	}
	light, err := builtIn(inputCombinedLight)
	if err != nil || len(light) < 20000 || len(dedupe(append([]string{}, light...))) != len(light) {
		t.Errorf("combined: %d entries, %v", len(light), err)
	}

	for text, want := range map[string]int{
		" 8.8.8.8 ": 1, "8.8.8.8/32": 1, "10.0.0.0/30, 10.0.0.0/29": 6, "10.0.0.0/31": 2,
		"nope": -1, "10.0.0.0/33": -1, "2001:db8::/64": -1, "0.0.0.0/0": -1, "10.0.0.0/8": -1,
	} {
		msg := loadRanges(text)().(inputLoadedMsg)
		if got := len(msg.input.Entries); want < 0 && msg.err == nil || want >= 0 && (msg.err != nil || got != want) {
			t.Errorf("%q: %d entries, %v; want %d", text, got, msg.err, want)
		}
	}
}

func TestFilePrompt(t *testing.T) {
	path := writeTemp(t, "my list.txt", "8.8.8.8\n8.8.8.8\n")
	u := newUI(t, DefaultConfig(), 80, 24)
	u.press("enter", "end")
	for range udpInputs {
		u.press("down")
	}
	u.press("enter")
	u.typeText("  '" + path + "x' ")
	u.press("enter")
	u.until("error", func() bool { return !u.m.loading })
	u.wantView("Enter file path", "Error:")

	u.press("esc", "enter")
	u.typeText("q") // must not quit
	u.press("backspace")
	u.typeText("  '" + path + "' ")
	u.press("enter")
	u.until("config", func() bool { return u.m.screen == screenConfig })
	u.wantView("1 resolvers loaded", "removed 1 duplicate")
	if u.quit {
		t.Error("typing q quit the program")
	}
}

func TestHomeExpansion(t *testing.T) {
	home := t.TempDir()
	t.Setenv("HOME", home)
	t.Setenv("USERPROFILE", home)
	for in, want := range map[string]string{
		"~/a.txt": filepath.Join(home, "a.txt"), " b.txt ": "b.txt", `"c d.txt"`: "c d.txt", "~x": "~x", "": "", `"`: `"`,
	} {
		if got := cleanPath(in); got != want {
			t.Errorf("cleanPath(%q) = %q, want %q", in, got, want)
		}
	}
}

func TestDoHNeedsURLs(t *testing.T) {
	cfg := DefaultConfig()
	cfg.DoH = true
	cfg.InputFile = writeTemp(t, "ips.txt", "8.8.8.8\n1.1.1.1\n")
	u := newUI(t, cfg, 80, 24)
	u.until("load", func() bool { return !u.m.loading })
	u.wantView("no usable resolvers", "skipped 2 IP addresses")
}

func TestStartRejects(t *testing.T) {
	t.Setenv("PATH", t.TempDir()) // no tunnel clients
	cases := map[string]struct {
		change func(*ui)
		want   string
	}{
		"zero workers":    {func(u *ui) { u.setField(fWorkers, "0") }, "workers"},
		"text workers":    {func(u *ui) { u.setField(fWorkers, "abc") }, `"abc" is not a whole number`},
		"empty count":     {func(u *ui) { u.setField(fCount, "") }, "Count"},
		"edns too big":    {func(u *ui) { u.setField(fEDNSSize, "70000") }, "EDNS size"},
		"bad domain":      {func(u *ui) { u.setField(fDomain, "http://x") }, "not a domain name"},
		"edns, no domain": {func(u *ui) { u.field(fEDNS); u.press("space") }, "need a tunnel domain"},
		"e2e, no key":     {func(u *ui) { u.field(fE2E); u.press("space") }, "needs a public key"},
		"e2e, bad key": {func(u *ui) {
			u.field(fE2E)
			u.press("space")
			u.setField(fPubkey, "ab")
			u.setField(fDomain, "t.x.com")
		}, "64 hex digits"},
		"no client": {func(u *ui) {
			u.field(fE2E)
			u.press("space")
			u.setField(fPubkey, testKey)
			u.setField(fDomain, "t.x.com")
		}, "dnstt-client not found"},
		"bad output":     {func(u *ui) { u.setField(fOutput, "/no/such/dir/r.json") }, "cannot save results"},
		"output = input": {func(u *ui) { u.setField(fOutput, u.m.inputPath) }, "overwrite its own input"},
	}
	for name, c := range cases {
		t.Run(name, func(t *testing.T) {
			u := configUI(t, 80, 24, nil)
			c.change(u)
			u.field(fStart)
			u.press("enter")
			if u.m.screen != screenConfig || u.m.err == nil {
				t.Fatalf("the scan started")
			}
			u.wantView("Error:", c.want)
			u.field(fDomain) // typing must still work
			before := u.m.text(txtDomain)
			u.typeText("zz")
			if u.m.text(txtDomain) != before+"zz" {
				t.Error("the domain field ignores typing after an error")
			}
		})
	}
}

func TestConfigNavigation(t *testing.T) {
	u := configUI(t, 80, 50, nil)
	u.setField(fOutput, "")
	for range 5 {
		u.press("backspace")
	}
	if u.m.screen != screenConfig {
		t.Fatal("backspace left the config screen")
	}
	u.field(fE2E)
	u.press("space")
	u.wantView("Pubkey", "Query Size", "client")
	u.field(fVaydns)
	u.press("enter")
	u.wantView("vaydns-client")
	if strings.Contains(u.m.View(), "Query Size") {
		t.Error("Query Size has no use with vaydns-client")
	}
	u.setField(fPubkey, testKey)
	u.field(fE2E)
	u.press("space", "space")
	if u.m.text(txtPubkey) != testKey {
		t.Error("turning E2E off erased the key")
	}
	u.press("esc")
	if u.m.screen != screenInput {
		t.Error("esc did not go back")
	}
}

func TestScanAndResults(t *testing.T) {
	u := configUI(t, 80, 24, func(c *Config) { c.Domain = "t.example.com" })
	speed := map[string]float64{"127.0.0.1": 30, "127.0.0.2": 10, "127.0.0.3": 20}
	cfg := u.run(
		step("ping", "ping_ms", passAll),
		step("resolve/tunnel", "resolve_ms", func(_ context.Context, ip string) (bool, float64) { return ip != "127.0.0.3", speed[ip] }),
	)
	u.until("results", func() bool { return u.m.screen == screenResults })
	u.wantView("2 resolvers passed all steps", "1 127.0.0.2 10", "resolve_ms", "Saved to")
	r := readReport(t, cfg.OutputFile)
	if len(r.Passed) != 2 || len(r.Failed) != 1 || r.Domain != "t.example.com" || r.Interrupted {
		t.Errorf("report: %+v", r)
	}
	if ips, _ := os.ReadFile(scanner.DefaultIPListPath(cfg.OutputFile)); string(ips) != "127.0.0.2\n127.0.0.1\n" {
		t.Errorf("IP list: %q", ips)
	}

	u.press("esc") // back to the settings, then scan again
	if u.m.screen != screenConfig || u.m.text(txtDomain) != "t.example.com" {
		t.Fatal("esc did not return to the settings")
	}
	u.run(step("ping", "ping_ms", func(context.Context, string) (bool, float64) { return false, 0 }))
	u.until("results", func() bool { return u.m.screen == screenResults })
	u.wantView("No resolvers passed all steps")
}

func TestCancel(t *testing.T) {
	u := configUI(t, 80, 24, nil)
	cfg := u.run(step("ping", "ping_ms", passAll), step("resolve", "resolve_ms", block))
	u.until("second step", func() bool { return u.m.steps[0].finished })
	u.press("q")
	u.wantView("Cancelling")
	u.until("results", func() bool { return u.m.screen == screenResults })
	u.wantView("scan stopped early", "not fully tested")
	if strings.Contains(u.m.View(), "passed all steps") {
		t.Error("untested resolvers are shown as passed")
	}
	if r := readReport(t, cfg.OutputFile); len(r.Passed) != 0 || len(r.Partial) != 3 || !r.Interrupted {
		t.Errorf("report: %+v", r)
	}
	if u.quit {
		t.Error("q during a scan quit the program")
	}
}

func TestCtrlCSavesThenQuits(t *testing.T) {
	u := configUI(t, 80, 24, nil)
	cfg := u.run(step("ping", "ping_ms", passAll), step("resolve", "resolve_ms", block))
	u.until("second step", func() bool { return u.m.steps[0].finished })
	u.press("ctrl+c")
	if u.quit {
		t.Fatal("quit before the scan ended")
	}
	u.until("quit", func() bool { return u.quit })
	readReport(t, cfg.OutputFile)

	u = configUI(t, 80, 24, nil)
	u.run(step("ping", "ping_ms", func(ctx context.Context, _ string) (bool, float64) {
		time.Sleep(300 * time.Millisecond)
		return true, 1
	}))
	u.press("ctrl+c", "ctrl+c")
	u.until("forced quit", func() bool { return u.quit })
}

func TestCancelBeforeAnyResultKeepsOldFile(t *testing.T) {
	u := configUI(t, 80, 24, nil)
	out := u.m.text(txtOutput)
	if err := os.WriteFile(out, []byte("old"), 0o644); err != nil {
		t.Fatal(err)
	}
	u.run(step("ping", "ping_ms", block))
	u.press("q")
	u.until("results", func() bool { return u.m.screen == screenResults })
	if raw, _ := os.ReadFile(out); string(raw) != "old" {
		t.Errorf("the old results were replaced by %q", raw)
	}
	if strings.Contains(u.m.View(), "Saved to") {
		t.Error("claims to have saved")
	}
}

func TestSaveErrorIsShown(t *testing.T) {
	if runtime.GOOS != "linux" {
		t.Skip("needs /dev/full")
	}
	u := configUI(t, 80, 24, func(c *Config) { c.OutputFile = "/dev/full" })
	u.run(step("ping", "ping_ms", passAll))
	u.until("results", func() bool { return u.m.screen == screenResults })
	u.wantView("failed to save results", "3 resolvers passed")
	if strings.Contains(u.m.View(), "Saved to") {
		t.Error("claims to have saved")
	}
}

func TestStepsAlwaysFinish(t *testing.T) {
	var ips strings.Builder
	for i := range 3000 {
		fmt.Fprintf(&ips, "10.0.%d.%d\n", i/250, i%250)
	}
	u := configUI(t, 80, 24, func(c *Config) { c.InputFile = writeTemp(t, "many.txt", ips.String()) })
	u.run(step("ping", "ping_ms", passAll), step("resolve", "resolve_ms", passAll))
	time.Sleep(100 * time.Millisecond) // let the updates pile up
	u.until("results", func() bool { return u.m.screen == screenResults })
	for _, s := range u.m.steps {
		if !s.finished || s.done != 3000 {
			t.Errorf("step %+v did not finish", s)
		}
	}
}

func TestCrashIsReported(t *testing.T) {
	u := configUI(t, 80, 24, nil)
	u.run(scanner.Step{Name: "nil check", SortBy: "x"}, scanner.Step{Name: "x"})
	u.until("results", func() bool { return u.m.screen == screenResults })
}

func resultsUI(t *testing.T, w, h, n int) *ui {
	u := newUI(t, DefaultConfig(), w, h)
	u.m.screen = screenResults
	u.m.saved, u.m.output = true, "results.json"
	for i := range n {
		u.m.report.Passed = append(u.m.report.Passed, scanner.IPRecord{IP: fmt.Sprintf("10.0.0.%d", i+1), Metrics: scanner.Metrics{
			"ping_ms": 1.5, "resolve_ms": 20, "e2e_ms": 900.25, "edns_max": 1232, "hijack": 0, "nxdomain_ok": 3}})
	}
	u.m.report.Steps = []scanner.StepResult{{Name: "ping", Tested: n, Passed: n}, {Name: "resolve/tunnel", Tested: n, Passed: n}}
	return u
}

func TestResultsScroll(t *testing.T) {
	for _, size := range [][2]int{{80, 24}, {60, 15}, {40, 8}, {200, 50}} {
		u := resultsUI(t, size[0], size[1], 100)
		u.press("end")
		u.wantView("10.0.0.100")
		u.press("down", "down", "up")
		u.press("home")
		seen := make(map[string]bool)
		for range 120 {
			for _, f := range strings.Fields(u.m.View()) {
				seen[f] = true
			}
			u.press("down")
		}
		for i := range 100 {
			if ip := fmt.Sprintf("10.0.0.%d", i+1); !seen[ip] {
				t.Fatalf("%v: %s can never be seen", size, ip)
			}
		}
		u.press("end")
		u.send(tea.WindowSizeMsg{Width: 200, Height: 90})
		if got := strings.Count(u.m.View(), "10.0.0."); got < 70 {
			t.Errorf("only %d rows after enlarging the window", got)
		}
	}
}

func TestTableFitsWidth(t *testing.T) {
	u := resultsUI(t, 80, 24, 3)
	u.wantView("e2e_ms resolve_ms ping_ms edns_max")
	u.m.report.Passed[1].IP = "https://" + strings.Repeat("long.", 40) + "example/dns-query"
	for _, w := range []int{40, 60, 80, 120} {
		u.send(tea.WindowSizeMsg{Width: w, Height: 24})
		u.wantView("e2e_ms", "900.2")
		for _, line := range strings.Split(u.m.View(), "\n") {
			if got := lipgloss.Width(line); strings.Contains(line, "900.2") && got > w {
				t.Errorf("width %d: row is %d wide", w, got)
			}
		}
	}
}
