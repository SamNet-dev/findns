package main

import (
	"errors"
	"fmt"
	"os"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/SamNet-dev/findns/internal/scanner"
	"github.com/spf13/cobra"
)

var chainCmd = &cobra.Command{
	Use:   "chain",
	Short: "Run your own sequence of scan steps",
	Long: `Run your own sequence of scan steps. Only resolvers that pass a step go on to
the next one.

A step is "type" or "type:key=value,key=value". Every step accepts count and
timeout (in seconds). Steps:
  ping, nxdomain
  resolve, resolve/tunnel, edns       domain
  e2e/dnstt, e2e/vaydns               domain, pubkey
  e2e/slipstream                      domain, cert (optional)
  doh/resolve, doh/resolve/tunnel     domain
  doh/e2e, doh/e2e/vaydns             domain, pubkey`,
	Example: `  findns chain -i list.txt -o out.json --step ping:count=1 --step resolve:domain=google.com`,
	RunE:    runChain,
}

func init() {
	f := chainCmd.Flags()
	f.StringArray("step", nil, `scan step in "type:key=val,key=val" format (repeat for more steps)`)
	f.Int("port-base", 0, "")
	f.MarkDeprecated("port-base", "findns now picks free ports by itself")
	f.Int("edns-size", defaults.EDNSSize, "EDNS0 buffer size in bytes")
	f.Int("query-size", defaults.QuerySize, "cap the size of the dnstt-client queries, in bytes (0 = no cap)")
	chainCmd.MarkFlagRequired("step")
	rootCmd.AddCommand(chainCmd)
}

type stepConfig struct {
	name   string
	params map[string]string
}

func parseStepFlag(raw string) (stepConfig, error) {
	name, paramStr, _ := strings.Cut(strings.TrimSpace(raw), ":")
	if name = strings.TrimSpace(name); name == "" {
		return stepConfig{}, errors.New("empty --step")
	}
	params := make(map[string]string)
	if paramStr != "" {
		for _, kv := range strings.Split(paramStr, ",") {
			k, v, ok := strings.Cut(kv, "=")
			k = strings.TrimSpace(k)
			if !ok || k == "" {
				return stepConfig{}, fmt.Errorf("invalid param %q in step %q", kv, name)
			}
			params[k] = strings.TrimSpace(v)
		}
	}
	return stepConfig{name: name, params: params}, nil
}

type chainOptions struct {
	ednsSize, querySize int
	slipstream          bool // the chain has an e2e/slipstream step
}

// stepParams lists the parameters of each step besides count and timeout.
var stepParams = map[string][]string{
	"ping":               nil,
	"nxdomain":           nil,
	"resolve":            {"domain"},
	"resolve/tunnel":     {"domain"},
	"edns":               {"domain"},
	"e2e/dnstt":          {"domain", "pubkey"},
	"e2e/vaydns":         {"domain", "pubkey"},
	"e2e/slipstream":     {"domain", "cert"},
	"doh/resolve":        {"domain"},
	"doh/resolve/tunnel": {"domain"},
	"doh/e2e":            {"domain", "pubkey"},
	"doh/e2e/vaydns":     {"domain", "pubkey"},
}

func buildStep(cfg stepConfig, opts chainOptions) (scanner.Step, error) {
	fail := func(err error) (scanner.Step, error) {
		return scanner.Step{}, fmt.Errorf("step %q: %w", cfg.name, err)
	}
	allowed, known := stepParams[cfg.name]
	if !known {
		return scanner.Step{}, fmt.Errorf("unknown step type %q", cfg.name)
	}
	for k := range cfg.params {
		if k != "count" && k != "timeout" && !slices.Contains(allowed, k) {
			return fail(fmt.Errorf("unknown param %q", k))
		}
	}
	number := func(key string, def, limit int) (int, error) {
		v, ok := cfg.params[key]
		if !ok {
			return def, nil
		}
		n, err := strconv.Atoi(v)
		if err != nil {
			return 0, fmt.Errorf("invalid %s %q", key, v)
		}
		return n, scanner.CheckRange(key, n, 1, limit)
	}

	secs := timeout
	if strings.Contains(cfg.name, "e2e") {
		secs = e2eTimeout
	}
	secs, err := number("timeout", secs, 3600)
	if err != nil {
		return fail(err)
	}
	n, err := number("count", count, 100)
	if err != nil {
		return fail(err)
	}
	domain, pubkey, cert := cfg.params["domain"], cfg.params["pubkey"], cfg.params["cert"]
	if slices.Contains(allowed, "domain") {
		if domain == "" {
			return fail(errors.New("missing required param 'domain'"))
		}
		if err := scanner.CheckDomain(domain); err != nil {
			return fail(err)
		}
	}
	if slices.Contains(allowed, "pubkey") {
		if pubkey == "" {
			return fail(errors.New("missing required param 'pubkey'"))
		}
		if err := scanner.CheckPubkey(pubkey); err != nil {
			return fail(err)
		}
	}
	if cert != "" {
		if err := scanner.CheckCert(cert); err != nil {
			return fail(err)
		}
	}

	step := scanner.Step{Name: cfg.name, Timeout: time.Duration(secs) * time.Second, SortBy: "resolve_ms"}
	bin := ""
	client := map[string]string{
		"e2e/dnstt": "dnstt-client", "doh/e2e": "dnstt-client",
		"e2e/vaydns": "vaydns-client", "doh/e2e/vaydns": "vaydns-client",
		"e2e/slipstream": "slipstream-client",
	}[cfg.name]
	if client != "" {
		step.SortBy = "e2e_ms"
		if bin, err = findBinary(client); err != nil {
			return fail(err)
		}
		if client == "dnstt-client" && opts.querySize > 0 && !scanner.SupportsMTU(bin) {
			note(scanner.NoMTUNote)
		}
	}

	switch cfg.name {
	case "ping":
		if err := scanner.PingAvailable(); err != nil {
			return fail(fmt.Errorf("this system has no ping program: %w", err))
		}
		step.Check, step.SortBy = scanner.PingCheck(n), "ping_ms"
	case "nxdomain":
		step.Check, step.SortBy = scanner.NXDomainCheck(n), "hijack"
	case "edns":
		step.Check, step.SortBy = scanner.EDNSCheck(domain, n, opts.ednsSize, opts.slipstream), "edns_max"
	case "resolve":
		step.Check = scanner.ResolveCheck(domain, n, opts.ednsSize)
	case "resolve/tunnel":
		step.Check = scanner.TunnelCheck(domain, n, opts.ednsSize, opts.slipstream)
	case "doh/resolve":
		step.Check = scanner.DoHResolveCheck(domain, n)
	case "doh/resolve/tunnel":
		step.Check = scanner.DoHTunnelCheck(domain, n)
	case "e2e/dnstt":
		step.Check = scanner.DnsttCheck(bin, domain, pubkey, opts.querySize)
	case "doh/e2e":
		step.Check = scanner.DoHDnsttCheck(bin, domain, pubkey, opts.querySize)
	case "e2e/vaydns":
		step.Check = scanner.VaydnsCheck(bin, domain, pubkey, false)
	case "doh/e2e/vaydns":
		step.Check = scanner.VaydnsCheck(bin, domain, pubkey, true)
	case "e2e/slipstream":
		step.Check = scanner.SlipstreamCheck(bin, domain, cert)
	}
	return step, nil
}

func runChain(cmd *cobra.Command, args []string) error {
	raw, _ := cmd.Flags().GetStringArray("step")
	var opts chainOptions
	opts.ednsSize, _ = cmd.Flags().GetInt("edns-size")
	opts.querySize, _ = cmd.Flags().GetInt("query-size")
	if err := errors.Join(
		scanner.CheckEDNSSize(opts.ednsSize),
		scanner.CheckQuerySize(opts.querySize),
	); err != nil {
		return err
	}

	opts.slipstream = slices.ContainsFunc(raw, func(r string) bool {
		name, _, _ := strings.Cut(r, ":")
		return strings.TrimSpace(name) == "e2e/slipstream"
	})

	var steps []scanner.Step
	doh := false
	for i, r := range raw {
		cfg, err := parseStepFlag(r)
		if err != nil {
			return err
		}
		step, err := buildStep(cfg, opts)
		if err != nil {
			return err
		}
		isDoH := strings.HasPrefix(cfg.name, "doh/")
		if i > 0 && isDoH != doh {
			return errors.New("doh/ steps test URLs and the other steps test IP addresses; they cannot be in one chain")
		}
		doh = isDoH
		steps = append(steps, step)
	}
	if len(steps) == 0 {
		return errors.New("at least one --step is needed")
	}

	targets, err := loadInput(doh)
	if err != nil {
		return err
	}
	if err := prepareOutput(); err != nil {
		return err
	}
	ctx, stop := scanContext()
	defer stop()

	report := scanner.RunChain(ctx, targets, workers, steps, newProgressFactory(), os.Stderr)
	if report.Interrupted {
		fmt.Fprintf(os.Stderr, "\n⚠ Interrupted: %d resolvers passed some steps but were not tested to the end\n", len(report.Partial))
		if len(report.Passed)+len(report.Failed)+len(report.Partial) == 0 {
			return errInterrupted
		}
	}
	if err := scanner.WriteChainReport(report, outputFile); err != nil {
		return fmt.Errorf("saving the results: %w", err)
	}
	fmt.Fprintf(os.Stderr, "\n  chain: %d passed | %d failed\n", len(report.Passed), len(report.Failed))
	note("results saved to %s", outputFile)
	for _, s := range report.Steps {
		if s.Passed == 0 && s.Tested > 0 {
			if diag := scanner.Diagnostic(s.Name); diag != "" {
				note("%s, first failure: %s", s.Name, diag)
			}
		}
	}
	return nil
}
