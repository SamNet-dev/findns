package main

import (
	"errors"
	"fmt"
	"net"
	"os"
	"slices"
	"sort"
	"strings"
	"time"

	"github.com/SamNet-dev/findns/internal/data"
	"github.com/SamNet-dev/findns/internal/scanner"
	"github.com/spf13/cobra"
)

// The colors of the scan report. They are empty if the output is not a terminal
// or if NO_COLOR is set (https://no-color.org).
var colorReset, colorGreen, colorRed, colorYellow, colorCyan, colorBold, colorDim, colorWhite string

func init() {
	if !isTTY() || os.Getenv("NO_COLOR") != "" {
		return
	}
	colorReset = "\033[0m"
	colorGreen = "\033[32m"
	colorRed = "\033[31m"
	colorYellow = "\033[33m"
	colorCyan = "\033[36m"
	colorBold = "\033[1m"
	colorDim = "\033[2m"
	colorWhite = "\033[37m"
}

var stepDescriptions = map[string]string{
	"ping":               "Testing ICMP reachability of resolvers",
	"resolve":            "Checking if resolvers can resolve standard domains",
	"nxdomain":           "Detecting DNS hijacking on non-existent domains",
	"edns":               "Testing EDNS0 support and buffer sizes",
	"resolve/tunnel":     "Verifying resolvers forward queries to your tunnel domain",
	"e2e/dnstt":          "Opening a real DNSTT tunnel through each resolver",
	"e2e/vaydns":         "Opening a real VayDNS tunnel through each resolver",
	"e2e/slipstream":     "Opening a real Slipstream tunnel through each resolver",
	"doh/resolve":        "Checking DoH resolver connectivity",
	"doh/resolve/tunnel": "Verifying DoH resolvers forward to your tunnel domain",
	"doh/e2e":            "Opening a real DNSTT tunnel through each DoH resolver",
	"doh/e2e/vaydns":     "Opening a real VayDNS tunnel through each DoH resolver",
}

var scanCmd = &cobra.Command{
	Use:   "scan",
	Short: "Full scan: ping, hijack, tunnel and e2e checks in one run",
	Long: `Run a complete resolver scan with all checks in sequence.
This is the recommended way to find working resolvers for DNS tunneling.

Steps with --domain:     ping -> nxdomain -> [edns] -> resolve/tunnel -> [e2e]
Steps without --domain:  ping -> resolve -> nxdomain
Steps with --doh:        doh/resolve/tunnel -> [doh/e2e]`,
	Example: `  findns scan --domain t.example.com
  findns scan -i resolvers.txt -o results.json --domain t.example.com --pubkey <key>
  findns scan -i doh-resolvers.txt --domain t.example.com --doh`,
	RunE: runScan,
}

func init() {
	f := scanCmd.Flags()
	f.String("domain", "", "tunnel domain (needed for the tunnel, edns and e2e steps)")
	f.String("pubkey", "", "DNSTT public key (enables the e2e test)")
	f.Bool("vaydns", false, "run the e2e test with vaydns-client instead of dnstt-client")
	f.String("cert", "", "Slipstream certificate (enables the Slipstream e2e test)")
	f.Bool("doh", false, "scan DoH resolvers instead of UDP")
	f.Bool("skip-ping", false, "skip ICMP ping step")
	f.Bool("skip-nxdomain", false, "skip NXDOMAIN hijack check")
	f.Bool("edns", false, "add the EDNS check (drops resolvers that do not support EDNS)")
	f.Int("edns-size", defaults.EDNSSize, "EDNS0 buffer size in bytes, lower it if replies are fragmented")
	f.Int("query-size", defaults.QuerySize, "cap the size of the dnstt-client queries, in bytes (0 = no cap)")
	f.StringSlice("cidr", nil, "CIDR range(s) to scan (e.g. --cidr 5.52.0.0/16)")
	f.String("cidr-file", "", "text file with one CIDR range per line to scan")
	f.String("output-ips", "", "file for the plain list of passed IPs (default: <output>_ips.txt)")
	f.Int("top", 10, "number of top results to display")
	f.Int("batch", 0, "scan N resolvers at a time, saving after each batch (0 = all at once)")
	f.Bool("resume", false, "continue an earlier scan: skip the IPs that are already in the output file")
	rootCmd.AddCommand(scanCmd)
}

func scanOptions(cmd *cobra.Command) scanner.Options {
	f := cmd.Flags()
	o := scanner.Options{Workers: workers, Timeout: timeout, Count: count, E2ETimeout: e2eTimeout}
	o.Domain, _ = f.GetString("domain")
	o.Pubkey, _ = f.GetString("pubkey")
	o.Vaydns, _ = f.GetBool("vaydns")
	o.Cert, _ = f.GetString("cert")
	o.DoH, _ = f.GetBool("doh")
	o.SkipPing, _ = f.GetBool("skip-ping")
	o.SkipNXDomain, _ = f.GetBool("skip-nxdomain")
	o.EDNS, _ = f.GetBool("edns")
	o.EDNSSize, _ = f.GetInt("edns-size")
	o.QuerySize, _ = f.GetInt("query-size")
	return o
}

// maxCIDRExpand limits --cidr, which is expanded in memory.
const maxCIDRExpand = 1_000_000

func loadCIDRs(ranges []string, file string) ([]string, error) {
	if file != "" {
		in, err := scanner.ReadText(file)
		if err != nil {
			return nil, fmt.Errorf("reading --cidr-file: %w", err)
		}
		for _, line := range strings.Split(string(in), "\n") {
			line, _, _ = strings.Cut(line, "#")
			if line = strings.TrimSpace(line); line != "" {
				ranges = append(ranges, line)
			}
		}
	}
	for i, r := range ranges {
		if ip := net.ParseIP(r); ip != nil && ip.To4() != nil {
			ranges[i] = r + "/32"
		}
	}
	total, err := data.TotalUsableIPs(ranges)
	if err != nil {
		return nil, err
	}
	if total > maxCIDRExpand {
		return nil, fmt.Errorf("the ranges have %d IPs (max %d); use 'findns local --discover' for large ranges", total, maxCIDRExpand)
	}
	expanded, err := data.ExpandCIDRsSampled(ranges, 0) // 0 = all IPs
	if err != nil {
		return nil, err
	}
	if len(expanded) == 0 {
		return nil, errors.New("the CIDR ranges have no usable IPv4 addresses")
	}
	for _, r := range ranges {
		if strings.Contains(r, ":") {
			note("skipping %s: IPv6 ranges are not supported here", r)
		}
	}
	seen := make(map[string]bool, len(expanded))
	unique := expanded[:0]
	for _, ip := range expanded {
		if !seen[ip] {
			seen[ip] = true
			unique = append(unique, ip)
		}
	}
	note("expanded %d range(s) to %d IPs", len(ranges), len(unique))
	return unique, nil
}

func runScan(cmd *cobra.Command, args []string) error {
	f := cmd.Flags()
	opts := scanOptions(cmd)
	topN, _ := f.GetInt("top")
	outputIPs, _ := f.GetString("output-ips")
	batchSize, _ := f.GetInt("batch")
	resume, _ := f.GetBool("resume")
	cidrs, _ := f.GetStringSlice("cidr")
	cidrFile, _ := f.GetString("cidr-file")

	if topN < 0 || batchSize < 0 {
		return errors.New("--top and --batch must not be negative")
	}
	pipeline, err := opts.Build()
	if err != nil {
		return err
	}
	steps := pipeline.Steps
	if len(steps) == 0 {
		return errors.New("no scan steps left: do not skip all of them")
	}

	var ips []string
	if f.Changed("cidr") || f.Changed("cidr-file") {
		if inputFile != "" {
			return errors.New("use either -i or --cidr / --cidr-file, not both")
		}
		if opts.DoH {
			return errors.New("--cidr gives IP addresses, but --doh needs URLs")
		}
		ips, err = loadCIDRs(cidrs, cidrFile)
	} else {
		ips, err = loadInput(opts.DoH)
	}
	if err != nil {
		return err
	}

	if err := prepareOutput(); err != nil {
		return err
	}
	if outputIPs == "" {
		outputIPs = scanner.DefaultIPListPath(outputFile)
	}
	if scanner.SameFile(outputIPs, outputFile) {
		return errors.New("--output-ips and -o must be different files")
	}
	if err := errors.Join(
		checkNotInput(outputIPs, inputFile),
		checkNotInput(outputIPs, cidrFile),
		checkNotInput(outputFile, cidrFile),
	); err != nil {
		return err
	}
	if err := scanner.CheckWritable(outputIPs); err != nil {
		return fmt.Errorf("cannot write the IP list: %w", err)
	}

	total := scanner.ChainReport{Domain: opts.Domain, Pipeline: scanner.StepNames(steps)}
	if resume {
		old, found, err := scanner.LoadForResume(outputFile, opts.Domain, steps)
		if err != nil {
			return fmt.Errorf("--resume: %w", err)
		}
		if found {
			total.Merge(old)
			seen := make(map[string]bool)
			for _, r := range slices.Concat(old.Passed, old.Failed) {
				seen[r.IP] = true
			}
			before := len(ips)
			ips = slices.DeleteFunc(slices.Clone(ips), func(ip string) bool { return seen[ip] })
			note("%s✔ Resume: skipping %d IPs that are done, %d left%s", colorGreen, before-len(ips), len(ips), colorReset)
			if len(ips) == 0 {
				return nil
			}
		}
	}

	printBanner(len(ips), opts.DoH, opts.Domain, steps)
	printPreFlight(len(ips), opts.Domain, pipeline)

	ctx, stop := scanContext()
	defer stop()
	scanStart := time.Now()

	if batchSize == 0 || batchSize > len(ips) {
		batchSize = len(ips)
	}
	batches := slices.Collect(slices.Chunk(ips, batchSize))
	for i, batch := range batches {
		if len(batches) > 1 {
			fmt.Fprintf(os.Stderr, "\n  %s━━━ Batch %d/%d (%d IPs) ━━━%s\n\n",
				colorCyan, i+1, len(batches), len(batch), colorReset)
		}
		report := scanner.RunChain(ctx, batch, workers, steps, newScanProgressFactory(len(steps), stepDescriptions), nil)
		total.Merge(report)
		total.Rank(steps)

		if len(total.Passed)+len(total.Failed)+len(total.Partial) == 0 {
			fmt.Fprintln(os.Stderr)
			return errInterrupted
		}
		if err := scanner.SaveScan(total, outputFile, outputIPs); err != nil {
			return fmt.Errorf("saving the results: %w", err)
		}
		if ctx.Err() != nil {
			total.Interrupted = total.Interrupted || i < len(batches)-1
			break
		}
		if len(batches) > 1 {
			fmt.Fprintf(os.Stderr, "  %s✔ Batch %d done, %d passed so far, saved to %s%s\n",
				colorGreen, i+1, len(total.Passed), outputFile, colorReset)
		}
	}

	printSummary(total, topN, time.Since(scanStart))
	if len(total.Passed) > 0 {
		fmt.Fprintf(os.Stderr, "  %s✔ IP list written to %s (%d IPs)%s\n", colorGreen, outputIPs, len(total.Passed), colorReset)
	}
	if total.Interrupted {
		fmt.Fprintf(os.Stderr, "  %s⚠ Interrupted. Run the same command with --resume to continue.%s\n", colorYellow, colorReset)
	}
	return nil
}

func pad(s string, width int) string {
	if len(s) >= width {
		return s
	}
	return s + strings.Repeat(" ", width-len(s))
}

func hline(left, fill, right string, width int) string {
	return left + strings.Repeat(fill, width) + right
}

func printPreFlight(ipCount int, domain string, p scanner.Pipeline) {
	w := os.Stderr
	for _, n := range p.Notes {
		fmt.Fprintf(w, "  %s⚠ %s%s\n", colorYellow, n, colorReset)
	}
	if !isTTY() {
		return
	}
	fmt.Fprintf(w, "  %sPre-flight:%s\n", colorBold, colorReset)
	fmt.Fprintf(w, "    %s✔%s %d resolvers loaded\n", colorGreen, colorReset, ipCount)
	fmt.Fprintf(w, "    %s✔%s %d workers\n", colorGreen, colorReset, workers)
	fmt.Fprintf(w, "    %s✔%s %d scan steps configured\n", colorGreen, colorReset, len(p.Steps))
	for _, bin := range p.Binaries {
		fmt.Fprintf(w, "    %s✔%s client: %s%s%s\n", colorGreen, colorReset, colorDim, bin, colorReset)
	}
	if domain != "" {
		fmt.Fprintf(w, "    %s✔%s Domain: %s%s%s\n", colorGreen, colorReset, colorCyan, domain, colorReset)
	}
	fmt.Fprintf(w, "\n")
}

func printBanner(count int, doh bool, domain string, steps []scanner.Step) {
	mode := "UDP"
	if doh {
		mode = "DoH"
	}

	// Dynamic box width: at least 38, wider if domain is long
	inner := 38
	if domain != "" && len(domain)+15 > inner {
		inner = len(domain) + 17
	}
	w := os.Stderr
	fmt.Fprintf(w, "\n")
	fmt.Fprintf(w, "  %s%s%s\n", colorDim, hline("\u250c", "\u2500", "\u2510", inner), colorReset)
	fmt.Fprintf(w, "  %s\u2502%s  %s%s%-*s%s%s\u2502%s\n", colorDim, colorReset, colorBold, colorCyan, inner-4, "findns", colorReset, colorDim, colorReset)
	fmt.Fprintf(w, "  %s\u2502%s  %s%-*s%s%s\u2502%s\n", colorDim, colorReset, colorDim, inner-4, "DNS Tunnel Resolver Scanner", colorReset, colorDim, colorReset)
	fmt.Fprintf(w, "  %s%s%s\n", colorDim, hline("\u251c", "\u2500", "\u2524", inner), colorReset)
	fmt.Fprintf(w, "  %s\u2502%s  Mode:      %s%s%s%s\u2502%s\n", colorDim, colorReset, colorWhite, pad(mode, inner-15), colorReset, colorDim, colorReset)
	fmt.Fprintf(w, "  %s\u2502%s  Resolvers: %s%s%s%s\u2502%s\n", colorDim, colorReset, colorWhite, pad(fmt.Sprintf("%d", count), inner-15), colorReset, colorDim, colorReset)
	if domain != "" {
		fmt.Fprintf(w, "  %s\u2502%s  Domain:    %s%s%s%s\u2502%s\n", colorDim, colorReset, colorCyan, pad(domain, inner-15), colorReset, colorDim, colorReset)
	}
	fmt.Fprintf(w, "  %s\u2502%s  Workers:   %s%s%s%s\u2502%s\n", colorDim, colorReset, colorWhite, pad(fmt.Sprintf("%d", workers), inner-15), colorReset, colorDim, colorReset)
	fmt.Fprintf(w, "  %s%s%s\n", colorDim, hline("\u2514", "\u2500", "\u2518", inner), colorReset)

	// Step plan
	fmt.Fprintf(w, "\n  %sPipeline:%s ", colorBold, colorReset)
	for i, s := range steps {
		if i > 0 {
			fmt.Fprintf(w, " %s\u2192%s ", colorDim, colorReset)
		}
		fmt.Fprintf(w, "%s%s%s", colorCyan, s.Name, colorReset)
	}
	fmt.Fprintf(w, "\n\n")
}

func printSummary(report scanner.ChainReport, topN int, totalTime time.Duration) {
	w := os.Stderr

	fmt.Fprintf(w, "\n")
	fmt.Fprintf(w, "  %s%s\u2550\u2550\u2550 RESULTS \u2550\u2550\u2550%s\n", colorBold, colorCyan, colorReset)
	fmt.Fprintf(w, "\n")

	// Step breakdown
	for _, step := range report.Steps {
		pct := 0
		if step.Tested > 0 {
			pct = step.Passed * 100 / step.Tested
		}

		// Color based on pass rate
		color := colorGreen
		icon := "\u2714" // checkmark
		if pct < 50 {
			color = colorYellow
			icon = "\u26a0" // warning
		}
		if pct < 20 {
			color = colorRed
			icon = "\u2718" // cross
		}

		// Mini bar for each step
		miniBar := miniProgressBar(pct, 10)
		fmt.Fprintf(w, "  %s%s%s %-18s %s  %s%4d/%-4d%s  %s(%d%%)%s  %s%.1fs%s\n",
			color, icon, colorReset,
			step.Name,
			miniBar,
			color, step.Passed, step.Tested, colorReset,
			colorDim, pct, colorReset,
			colorDim, step.Seconds, colorReset)
	}

	// Total time
	fmt.Fprintf(w, "\n  %sTotal time: %s%s\n", colorDim, totalTime.Truncate(time.Millisecond), colorReset)

	// Divider
	fmt.Fprintf(w, "  %s%s%s\n", colorDim, strings.Repeat("\u2500", 50), colorReset)

	if len(report.Passed) == 0 {
		fmt.Fprintf(w, "\n  %s\u2718 No resolvers passed all steps%s\n", colorRed, colorReset)
		for _, step := range report.Steps {
			if step.Passed == 0 && step.Tested > 0 {
				printHint(step.Name)
				break // the steps after it had nothing to test
			}
		}
		fmt.Fprintf(w, "\n  %sSee full guide: https://github.com/SamNet-dev/findns/blob/main/GUIDE.md%s\n", colorDim, colorReset)
		fmt.Fprintln(w)
		return
	}

	fmt.Fprintf(w, "\n  %s\u2714 %d resolvers passed all steps%s\n", colorGreen, len(report.Passed), colorReset)

	// Top N results table
	limit := topN
	if len(report.Passed) < limit {
		limit = len(report.Passed)
	}

	fmt.Fprintf(w, "\n  %s\u250c%s\u2510%s\n", colorDim, strings.Repeat("\u2500", 60), colorReset)
	fmt.Fprintf(w, "  %s\u2502%s %sTop %d Resolvers%s%s%s\u2502%s\n",
		colorDim, colorReset, colorBold, limit, colorReset,
		strings.Repeat(" ", max(0, 60-17-digitCount(limit))), colorDim, colorReset)
	fmt.Fprintf(w, "  %s\u251c%s\u2524%s\n", colorDim, strings.Repeat("\u2500", 60), colorReset)

	for i := 0; i < limit; i++ {
		r := report.Passed[i]

		// Build metrics string with sorted keys
		var metricParts []string
		if r.Metrics != nil {
			keys := make([]string, 0, len(r.Metrics))
			for k := range r.Metrics {
				keys = append(keys, k)
			}
			sort.Strings(keys)
			for _, k := range keys {
				v := r.Metrics[k]
				metricParts = append(metricParts, fmt.Sprintf("%s%s=%s%s", colorDim, k, formatMetric(v), colorReset))
			}
		}

		metrics := strings.Join(metricParts, "  ")
		fmt.Fprintf(w, "  %s\u2502%s %s%2d.%s %s%s%-15s%s  %s %s\u2502%s\n",
			colorDim, colorReset,
			colorDim, i+1, colorReset,
			colorBold, colorCyan, r.IP, colorReset,
			metrics,
			// Padding is hard without knowing actual widths, so just close the box
			colorDim, colorReset)
	}

	fmt.Fprintf(w, "  %s\u2514%s\u2518%s\n", colorDim, strings.Repeat("\u2500", 60), colorReset)

	if len(report.Passed) > limit {
		fmt.Fprintf(w, "  %s... and %d more in %s%s\n", colorDim, len(report.Passed)-limit, outputFile, colorReset)
	}

	// Next steps guidance
	fmt.Fprintf(w, "\n  %sNext steps:%s\n", colorBold, colorReset)
	fmt.Fprintf(w, "    %s\u2022%s Results saved to %s%s%s\n", colorDim, colorReset, colorCyan, outputFile, colorReset)
	// Check if e2e was in pipeline
	hasE2E := false
	hasTunnel := false
	for _, s := range report.Steps {
		if strings.Contains(s.Name, "e2e") {
			hasE2E = true
		}
		if strings.Contains(s.Name, "tunnel") {
			hasTunnel = true
		}
	}
	if hasTunnel && !hasE2E && len(report.Passed) > 0 {
		fmt.Fprintf(w, "    %s\u2022%s Run with --pubkey to test full tunnel connectivity (e2e)\n", colorDim, colorReset)
	}
	fmt.Fprintln(w)
}

// printHint explains the usual reasons why no resolver passed a step.
func printHint(step string) {
	var lines []string
	switch step {
	case "ping":
		lines = []string{"No resolver answered a ping. ICMP may be blocked: try --skip-ping."}
	case "resolve/tunnel", "doh/resolve/tunnel":
		lines = []string{
			"No resolver could reach your tunnel server. Possible causes:",
			"  1. The domain is not delegated: it needs an NS record, and an A record for that name server.",
			"     Check: https://dns.google/resolve?name=<your-domain>&type=TXT",
			"     Your server's IP in \"Comment\" means that the delegation works.",
			"  2. The tunnel server is not running, or port 53 on it is closed.",
			"See: https://github.com/SamNet-dev/findns/blob/main/GUIDE.md#tunnel-domain",
		}
	case "e2e/dnstt", "e2e/vaydns", "e2e/slipstream", "doh/e2e", "doh/e2e/vaydns":
		lines = []string{"No tunnel worked. Check that the server is running and that the domain and the key are correct."}
	}
	if diag := scanner.Diagnostic(step); diag != "" {
		lines = append(lines, "First failure: "+diag)
	}
	for i, line := range lines {
		if i == 0 {
			fmt.Fprintf(os.Stderr, "\n  %s\u26a0 %s%s\n", colorYellow, line, colorReset)
		} else {
			fmt.Fprintf(os.Stderr, "  %s  %s%s\n", colorDim, line, colorReset)
		}
	}
}

func miniProgressBar(pct, width int) string {
	filled := pct * width / 100
	bar := make([]rune, width)
	for i := range bar {
		if i < filled {
			bar[i] = '\u2588' // █
		} else {
			bar[i] = '\u2591' // ░
		}
	}
	return string(bar)
}

func formatMetric(v float64) string {
	if v == float64(int(v)) {
		return fmt.Sprintf("%d", int(v))
	}
	return fmt.Sprintf("%.1f", v)
}

func digitCount(n int) int {
	return len(fmt.Sprintf("%d", n))
}
