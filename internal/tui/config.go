package tui

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"github.com/SamNet-dev/findns/internal/scanner"
	"github.com/spf13/pflag"
)

const defaultOutput = "results.json"

// Config holds the settings that the TUI starts with.
type Config struct {
	scanner.Options
	E2E           bool // implied by Pubkey, Cert and Vaydns
	InputFile     string
	OutputFile    string
	IncludeFailed bool
}

func DefaultConfig() Config {
	return Config{Options: scanner.DefaultOptions(), OutputFile: defaultOutput}
}

// BindFlags adds the flags of `findns scan` that the TUI supports. The current
// values of cfg are the defaults.
func BindFlags(fs *pflag.FlagSet, cfg *Config) {
	fs.StringVar(&cfg.Domain, "domain", cfg.Domain, "tunnel domain (e.g. t.example.com)")
	fs.StringVar(&cfg.Pubkey, "pubkey", cfg.Pubkey, "server public key, enables the e2e test")
	fs.StringVar(&cfg.Cert, "cert", cfg.Cert, "Slipstream certificate, enables the Slipstream e2e test")
	fs.BoolVar(&cfg.Vaydns, "vaydns", cfg.Vaydns, "use vaydns-client instead of dnstt-client for the e2e test")
	fs.BoolVar(&cfg.E2E, "e2e", cfg.E2E, "turn on the e2e section")
	fs.BoolVar(&cfg.DoH, "doh", cfg.DoH, "scan DoH resolvers instead of UDP")
	fs.BoolVar(&cfg.SkipPing, "skip-ping", cfg.SkipPing, "skip the ping step")
	fs.BoolVar(&cfg.SkipNXDomain, "skip-nxdomain", cfg.SkipNXDomain, "skip the NXDOMAIN hijack check")
	fs.BoolVar(&cfg.EDNS, "edns", cfg.EDNS, "add the EDNS payload size check")
	fs.IntVar(&cfg.EDNSSize, "edns-size", cfg.EDNSSize, "EDNS0 UDP payload size in bytes")
	fs.IntVar(&cfg.QuerySize, "query-size", cfg.QuerySize, "cap on the query size of dnstt-client in bytes (0 = no cap)")
	fs.IntVar(&cfg.Workers, "workers", cfg.Workers, "concurrent workers")
	fs.IntVarP(&cfg.Timeout, "timeout", "t", cfg.Timeout, "timeout per attempt in seconds")
	fs.IntVarP(&cfg.Count, "count", "c", cfg.Count, "attempts per resolver")
	fs.IntVar(&cfg.E2ETimeout, "e2e-timeout", cfg.E2ETimeout, "timeout of an e2e test in seconds")
	fs.StringVarP(&cfg.InputFile, "input", "i", cfg.InputFile, "input file (text or JSON)")
	fs.StringVarP(&cfg.OutputFile, "output", "o", cfg.OutputFile, "output JSON file")
	fs.BoolVar(&cfg.IncludeFailed, "include-failed", cfg.IncludeFailed, "also scan the failed IPs of a JSON input file")
}

// normalize fills in what other settings imply.
func (c *Config) normalize() {
	c.E2E = c.E2E || c.Pubkey != "" || c.Cert != "" || c.Vaydns
	c.InputFile = cleanPath(c.InputFile)
	if c.OutputFile = cleanPath(c.OutputFile); c.OutputFile == "" {
		c.OutputFile = defaultOutput
	}
}

func (c Config) checkNumbers() error {
	return errors.Join(
		scanner.CheckLimits(c.Workers, c.Timeout, c.Count, c.E2ETimeout),
		scanner.CheckEDNSSize(c.EDNSSize),
		scanner.CheckQuerySize(c.QuerySize),
	)
}

// parseFlagLine applies flags typed in the CLI Flags box to a copy of base.
func parseFlagLine(base Config, line string) (Config, error) {
	args, err := splitArgs(line)
	if err != nil {
		return base, err
	}
	// Accept a pasted command, such as "findns scan --domain t.example.com".
	if len(args) > 0 && strings.Contains(strings.ToLower(filepath.Base(args[0])), "findns") {
		args = args[1:]
	}
	if len(args) > 0 && (args[0] == "scan" || args[0] == "tui") {
		args = args[1:]
	}

	cfg := base
	fs := pflag.NewFlagSet("flags", pflag.ContinueOnError)
	fs.Usage = func() {}
	BindFlags(fs, &cfg)
	if err := fs.Parse(args); err != nil {
		if errors.Is(err, pflag.ErrHelp) {
			err = errors.New("see the examples below for the flags")
		}
		return base, err
	}
	if fs.NArg() > 0 {
		return base, fmt.Errorf("unexpected %q: every value needs a flag before it", fs.Arg(0))
	}
	if err := cfg.checkNumbers(); err != nil {
		return base, err
	}
	cfg.normalize()
	return cfg, nil
}

// splitArgs splits a line into arguments. Quotes keep spaces together. A
// backslash is an ordinary character, because Windows paths contain it.
func splitArgs(s string) ([]string, error) {
	var args []string
	var current strings.Builder
	var quote rune
	started := false
	for _, r := range s {
		switch {
		case quote != 0 && r == quote:
			quote = 0
		case quote != 0:
			current.WriteRune(r)
		case r == '"' || r == '\'':
			quote, started = r, true
		case r == ' ' || r == '\t':
			if started {
				args = append(args, current.String())
				current.Reset()
				started = false
			}
		default:
			current.WriteRune(r)
			started = true
		}
	}
	if quote != 0 {
		return nil, fmt.Errorf("the quote %c is not closed", quote)
	}
	if started {
		args = append(args, current.String())
	}
	return args, nil
}

// cleanPath does for a typed path what a shell would do: it removes spaces and
// quotes around it and expands ~.
func cleanPath(path string) string {
	path = strings.TrimSpace(path)
	if n := len(path); n >= 2 && (path[0] == '"' || path[0] == '\'') && path[n-1] == path[0] {
		path = path[1 : n-1]
	}
	if path == "~" || strings.HasPrefix(path, "~/") || strings.HasPrefix(path, `~\`) {
		if home, err := os.UserHomeDir(); err == nil {
			path = filepath.Join(home, path[1:])
		}
	}
	return path
}
