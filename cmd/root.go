package main

import (
	"context"
	"errors"
	"fmt"
	"os"
	"os/signal"
	"runtime/debug"
	"syscall"
	"time"

	"github.com/SamNet-dev/findns/internal/binutil"
	"github.com/SamNet-dev/findns/internal/data"
	"github.com/SamNet-dev/findns/internal/scanner"
	"github.com/SamNet-dev/findns/internal/tui"
	"github.com/spf13/cobra"
)

// version is set by the release build with -ldflags "-X main.version=v1.2.3".
var version string

var defaults = scanner.DefaultOptions()

var (
	inputFile     string
	outputFile    string
	includeFailed bool
	workers       int
	timeout       int
	count         int
	e2eTimeout    int
)

var errInterrupted = errors.New("interrupted before any resolver was tested; nothing saved")

var rootCmd = &cobra.Command{
	Use:               "findns",
	Short:             "DNS tunnel scanner - test resolvers for tunneling viability",
	CompletionOptions: cobra.CompletionOptions{DisableDefaultCmd: true},
	SilenceUsage:      true,
	PersistentPreRunE: func(cmd *cobra.Command, args []string) error {
		return scanner.CheckLimits(workers, timeout, count, e2eTimeout)
	},
	// Launch TUI when no subcommand is given
	RunE: func(cmd *cobra.Command, args []string) error {
		cfg := tui.DefaultConfig()
		cfg.InputFile = inputFile
		cfg.IncludeFailed = includeFailed
		if outputFile != "" {
			cfg.OutputFile = outputFile
		}
		cfg.Workers = workers
		cfg.Timeout = timeout
		cfg.Count = count
		cfg.E2ETimeout = e2eTimeout
		return tui.Run(cfg)
	},
}

func init() {
	f := rootCmd.PersistentFlags()
	f.StringVarP(&inputFile, "input", "i", "", "input file, text or JSON (default: the bundled resolvers)")
	f.StringVarP(&outputFile, "output", "o", "", "output JSON file (default: results.json)")
	f.BoolVar(&includeFailed, "include-failed", false, "also scan failed IPs from JSON input")
	f.IntVar(&workers, "workers", defaults.Workers, "concurrent workers")
	f.IntVarP(&timeout, "timeout", "t", defaults.Timeout, "timeout per attempt in seconds")
	f.IntVarP(&count, "count", "c", defaults.Count, "number of attempts per resolver")
	f.IntVar(&e2eTimeout, "e2e-timeout", defaults.E2ETimeout, "timeout for e2e tunnel tests in seconds")
	rootCmd.Version = versionString()
}

func versionString() string {
	if version != "" {
		return version
	}
	if info, ok := debug.ReadBuildInfo(); ok && info.Main.Version != "" {
		return info.Main.Version
	}
	return "(devel)"
}

func Execute() {
	rejectArgs(rootCmd)
	if err := rootCmd.Execute(); err != nil {
		os.Exit(1)
	}
}

// rejectArgs makes every command refuse stray arguments. Without this,
// "findns scan my-list.txt" ignores the file and scans the bundled list.
func rejectArgs(cmd *cobra.Command) {
	for _, c := range cmd.Commands() {
		c.Args = func(c *cobra.Command, args []string) error {
			if len(args) > 0 {
				return fmt.Errorf("unexpected argument %q for %q (use -i for the input file)", args[0], c.CommandPath())
			}
			return nil
		}
		rejectArgs(c)
	}
}

func note(format string, args ...any) {
	fmt.Fprintf(os.Stderr, "  "+format+"\n", args...)
}

// scanContext is cancelled by Ctrl+C or by a kill. A second signal ends findns
// at once.
func scanContext() (context.Context, context.CancelFunc) {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	context.AfterFunc(ctx, stop)
	return ctx, stop
}

// prepareOutput sets the default output file and makes sure, before the scan,
// that the results can be saved.
func prepareOutput() error {
	if outputFile == "" {
		outputFile = "results.json"
		note("no -o flag: results will be saved to %s", outputFile)
	}
	if err := checkNotInput(outputFile, inputFile); err != nil {
		return err
	}
	if err := scanner.CheckWritable(outputFile); err != nil {
		return fmt.Errorf("cannot write the output file: %w", err)
	}
	return nil
}

// checkNotInput refuses to replace the user's own list with results.
func checkNotInput(output, input string) error {
	if scanner.SameFile(output, input) {
		return fmt.Errorf("%s is the input file and would be overwritten; choose another name with -o", output)
	}
	return nil
}

// loadInput returns the resolvers to test: DoH URLs or IP addresses.
func loadInput(doh bool) ([]string, error) {
	if inputFile == "" {
		if doh {
			note("no -i flag: using %d well-known DoH resolvers", len(scanner.WellKnownDoH))
			return scanner.WellKnownDoH, nil
		}
		ips, err := data.IRResolvers()
		if err != nil {
			return nil, fmt.Errorf("reading the bundled resolvers: %w", err)
		}
		note("no -i flag: using %d bundled Iranian resolvers (offline)", len(ips))
		return ips, nil
	}
	in, err := scanner.LoadInput(inputFile, includeFailed)
	if err != nil {
		return nil, err
	}
	in.Only(doh)
	for _, n := range in.Notes {
		note("input: %s", n)
	}
	if len(in.Entries) == 0 {
		if doh {
			return nil, fmt.Errorf("no DoH URLs (https://...) in %s", inputFile)
		}
		return nil, fmt.Errorf("no resolver IPs in %s", inputFile)
	}
	return in.Entries, nil
}

func findBinary(name string) (string, error) {
	return binutil.Find(name)
}

func isTTY() bool {
	fi, err := os.Stderr.Stat()
	if err != nil {
		return false
	}
	return fi.Mode()&os.ModeCharDevice != 0
}

func newProgress(label string) scanner.ProgressFunc {
	if !isTTY() {
		return nil
	}
	start := time.Now()
	return func(done, total, passed, failed int) {
		if total == 0 {
			return
		}
		pct := done * 100 / total
		elapsed := time.Since(start).Truncate(time.Second)
		bar := progressBar(pct, 20)
		fmt.Fprintf(os.Stderr, "\r\033[2K  \033[1m%s\033[0m  %s  %d/%d  \033[32m%d \u2714\033[0m  \033[31m%d \u2718\033[0m  \033[2m%s\033[0m",
			label, bar, done, total, passed, failed, elapsed)
		if done == total {
			elapsed = time.Since(start).Truncate(time.Second)
			fmt.Fprintf(os.Stderr, "\r\033[2K  \033[32m\u2714\033[0m \033[1m%s\033[0m  %d/%d passed  \033[2m%s\033[0m\n",
				label, passed, total, elapsed)
		}
	}
}

func newProgressFactory() scanner.ProgressFactory {
	if !isTTY() {
		return nil
	}
	return func(stepName string) scanner.ProgressFunc {
		return newProgress(stepName)
	}
}

func newScanProgressFactory(totalSteps int, descriptions map[string]string) scanner.ProgressFactory {
	if !isTTY() {
		return nil
	}
	stepNum := 0
	return func(stepName string) scanner.ProgressFunc {
		stepNum++
		label := fmt.Sprintf("[%d/%d] %s", stepNum, totalSteps, stepName)

		// Print step description banner
		w := os.Stderr
		if desc, ok := descriptions[stepName]; ok {
			fmt.Fprintf(w, "  %s── %s ─────────────────────────────────%s\n", colorDim, desc, colorReset)
		}

		start := time.Now()
		warnedLow := false

		return func(done, total, passed, failed int) {
			if total == 0 {
				return
			}
			pct := done * 100 / total
			elapsed := time.Since(start).Truncate(time.Second)
			bar := progressBar(pct, 20)
			fmt.Fprintf(w, "\r\033[2K  \033[1m%s\033[0m  %s  %d/%d  \033[32m%d \u2714\033[0m  \033[31m%d \u2718\033[0m  \033[2m%s\033[0m",
				label, bar, done, total, passed, failed, elapsed)

			// Live warning: after 25% done with enough samples, if pass rate < 5%
			if !warnedLow && done > 20 && done >= total/4 {
				rate := passed * 100 / done
				if rate < 5 {
					warnedLow = true
					fmt.Fprintf(w, "\n  %s\u26a0 Very low pass rate (%d%%) — check configuration%s\n", colorYellow, rate, colorReset)
				}
			}

			// Completion: inter-step summary
			if done == total {
				elapsed = time.Since(start).Truncate(time.Second)
				passRate := 0
				if total > 0 {
					passRate = passed * 100 / total
				}
				color := colorGreen
				if passRate < 50 {
					color = colorYellow
				}
				if passRate < 20 {
					color = colorRed
				}
				fmt.Fprintf(w, "\r\033[2K  %s\u2714%s %-18s  %s%d/%d passed (%d%%)%s  %s%s%s\n",
					color, colorReset,
					stepName,
					color, passed, total, passRate, colorReset,
					colorDim, elapsed, colorReset)
				if stepNum < totalSteps && passed > 0 {
					fmt.Fprintf(w, "  %s\u21b3 %d resolvers advancing to next step%s\n", colorDim, passed, colorReset)
				}
			}
		}
	}
}

func progressBar(pct, width int) string {
	filled := pct * width / 100
	bar := make([]rune, width)
	for i := range bar {
		if i < filled {
			bar[i] = '\u2588' // █
		} else {
			bar[i] = '\u2591' // ░
		}
	}
	return fmt.Sprintf("\033[36m%s\033[0m %3d%%", string(bar), pct)
}
