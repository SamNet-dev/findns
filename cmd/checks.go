package main

import (
	"errors"
	"fmt"
	"os"
	"time"

	"github.com/SamNet-dev/findns/internal/scanner"
	"github.com/spf13/cobra"
)

// The commands that run a single check on a list of resolvers.

func init() {
	// Without a RunE, cobra would accept "findns doh typo" and exit with 0.
	help := func(cmd *cobra.Command, args []string) error { return cmd.Help() }
	doh := &cobra.Command{Use: "doh", Short: "Test DoH (DNS-over-HTTPS) resolvers", RunE: help}
	e2e := &cobra.Command{Use: "e2e", Short: "End-to-end tunnel connectivity test", RunE: help}
	resolve := resolveCommand(false)
	dohResolve := resolveCommand(true)
	resolve.AddCommand(tunnelCommand(false))
	dohResolve.AddCommand(tunnelCommand(true))
	doh.AddCommand(dohResolve, tunnelCommand(true), dnsttCommand(true))
	e2e.AddCommand(dnsttCommand(false), slipstreamCommand(), vaydnsCommand())
	rootCmd.AddCommand(pingCommand(), resolve, nxdomainCommand(), ednsCommand(), e2e, doh)
}

func pingCommand() *cobra.Command {
	return &cobra.Command{
		Use:   "ping",
		Short: "Check IP reachability via ICMP ping",
		RunE: func(cmd *cobra.Command, args []string) error {
			if err := scanner.PingAvailable(); err != nil {
				return fmt.Errorf("this system has no ping program: %w", err)
			}
			return runCheck("ping", false, timeout, scanner.PingCheck(count), "ping_ms")
		},
	}
}

func nxdomainCommand() *cobra.Command {
	return &cobra.Command{
		Use:   "nxdomain",
		Short: "Test NXDOMAIN integrity (detect DNS hijacking)",
		RunE: func(cmd *cobra.Command, args []string) error {
			return runCheck("nxdomain", false, timeout, scanner.NXDomainCheck(count), "")
		},
	}
}

func resolveCommand(doh bool) *cobra.Command {
	cmd := &cobra.Command{Use: "resolve", Short: "Test if resolvers can resolve a given domain"}
	if doh {
		cmd.Short = "Test if DoH resolvers can resolve a given domain"
	}
	domain := domainFlag(cmd, "domain to test, e.g. google.com")
	cmd.RunE = func(cmd *cobra.Command, args []string) error {
		if err := scanner.CheckDomain(*domain); err != nil {
			return err
		}
		if doh {
			return runCheck("doh/resolve", true, timeout, scanner.DoHResolveCheck(*domain, count), "resolve_ms")
		}
		return runCheck("resolve", false, timeout, scanner.ResolveCheck(*domain, count, defaults.EDNSSize), "resolve_ms")
	}
	return cmd
}

func tunnelCommand(doh bool) *cobra.Command {
	cmd := &cobra.Command{
		Use:   "tunnel",
		Short: "Test if resolvers forward queries to your tunnel server",
		Long: `Test if resolvers forward queries to your tunnel server.

Asks each resolver for the TXT record of a random name below the tunnel domain,
which is what the tunnel clients do. The test fails if the domain is not
delegated (no NS record) or if the resolver cannot reach your server.`,
	}
	domain := domainFlag(cmd, "tunnel domain, e.g. t.example.com")
	slipstream := false
	if !doh {
		slipstreamFlag(cmd, &slipstream)
	}
	cmd.RunE = func(cmd *cobra.Command, args []string) error {
		if err := scanner.CheckDomain(*domain); err != nil {
			return err
		}
		if doh {
			return runCheck("doh/resolve/tunnel", true, timeout, scanner.DoHTunnelCheck(*domain, count), "resolve_ms")
		}
		return runCheck("resolve/tunnel", false, timeout, scanner.TunnelCheck(*domain, count, defaults.EDNSSize, slipstream), "resolve_ms")
	}
	return cmd
}

func ednsCommand() *cobra.Command {
	cmd := &cobra.Command{Use: "edns", Short: "Test which EDNS buffer sizes resolvers accept"}
	domain := domainFlag(cmd, "tunnel domain to test against")
	slipstream := false
	slipstreamFlag(cmd, &slipstream)
	size := cmd.Flags().Int("edns-size", defaults.EDNSSize, "largest EDNS0 buffer size to test, in bytes")
	cmd.RunE = func(cmd *cobra.Command, args []string) error {
		if err := errors.Join(scanner.CheckDomain(*domain), scanner.CheckEDNSSize(*size)); err != nil {
			return err
		}
		return runCheck("edns", false, timeout, scanner.EDNSCheck(*domain, count, *size, slipstream), "edns_max")
	}
	return cmd
}

func dnsttCommand(doh bool) *cobra.Command {
	cmd := &cobra.Command{Use: "dnstt", Short: "Test a real DNSTT tunnel through each resolver"}
	if doh {
		cmd.Use, cmd.Short = "e2e", "Test a real DNSTT tunnel through each DoH resolver"
	}
	domain := domainFlag(cmd, "tunnel domain")
	pubkey := pubkeyFlag(cmd)
	size := cmd.Flags().Int("query-size", defaults.QuerySize, "cap the size of the dnstt-client queries, in bytes (0 = no cap)")
	cmd.RunE = func(cmd *cobra.Command, args []string) error {
		if err := errors.Join(scanner.CheckDomain(*domain), scanner.CheckPubkey(*pubkey), scanner.CheckQuerySize(*size)); err != nil {
			return err
		}
		bin, err := findBinary("dnstt-client")
		if err != nil {
			return err
		}
		if *size > 0 && !scanner.SupportsMTU(bin) {
			note(scanner.NoMTUNote)
		}
		if doh {
			return runCheck("doh/e2e", true, e2eTimeout, scanner.DoHDnsttCheck(bin, *domain, *pubkey, *size), "e2e_ms")
		}
		return runCheck("e2e/dnstt", false, e2eTimeout, scanner.DnsttCheck(bin, *domain, *pubkey, *size), "e2e_ms")
	}
	return cmd
}

func vaydnsCommand() *cobra.Command {
	cmd := &cobra.Command{Use: "vaydns", Short: "Test a real VayDNS tunnel through each resolver"}
	domain := domainFlag(cmd, "tunnel domain")
	pubkey := pubkeyFlag(cmd)
	doh := cmd.Flags().Bool("doh", false, "test DoH resolvers instead of UDP")
	cmd.RunE = func(cmd *cobra.Command, args []string) error {
		if err := errors.Join(scanner.CheckDomain(*domain), scanner.CheckPubkey(*pubkey)); err != nil {
			return err
		}
		bin, err := findBinary("vaydns-client")
		if err != nil {
			return err
		}
		label := "e2e/vaydns"
		if *doh {
			label = "doh/e2e/vaydns"
		}
		return runCheck(label, *doh, e2eTimeout,
			scanner.VaydnsCheck(bin, *domain, *pubkey, *doh), "e2e_ms")
	}
	return cmd
}

func slipstreamCommand() *cobra.Command {
	cmd := &cobra.Command{Use: "slipstream", Short: "Test a real Slipstream tunnel through each resolver"}
	domain := domainFlag(cmd, "tunnel domain")
	cert := cmd.Flags().String("cert", "", "certificate of the server, for pinning (optional)")
	cmd.RunE = func(cmd *cobra.Command, args []string) error {
		if err := scanner.CheckDomain(*domain); err != nil {
			return err
		}
		if *cert != "" {
			if err := scanner.CheckCert(*cert); err != nil {
				return err
			}
		}
		bin, err := findBinary("slipstream-client")
		if err != nil {
			return err
		}
		return runCheck("e2e/slipstream", false, e2eTimeout,
			scanner.SlipstreamCheck(bin, *domain, *cert), "e2e_ms")
	}
	return cmd
}

func domainFlag(cmd *cobra.Command, usage string) *string {
	v := cmd.Flags().String("domain", "", usage)
	cmd.MarkFlagRequired("domain")
	return v
}

func slipstreamFlag(cmd *cobra.Command, v *bool) {
	cmd.Flags().BoolVar(v, "slipstream", false, "the tunnel server is slipstream-server, which needs another kind of query")
}

func pubkeyFlag(cmd *cobra.Command) *string {
	v := cmd.Flags().String("pubkey", "", "public key of the server (64 hex digits)")
	cmd.MarkFlagRequired("pubkey")
	return v
}

// runCheck loads the resolvers, runs one check on them and writes the report.
func runCheck(label string, doh bool, timeoutSecs int, check scanner.CheckFunc, sortBy string) error {
	targets, err := loadInput(doh)
	if err != nil {
		return err
	}
	if err := prepareOutput(); err != nil {
		return err
	}
	ctx, stop := scanContext()
	defer stop()

	start := time.Now()
	results := scanner.RunPool(ctx, targets, workers, time.Duration(timeoutSecs)*time.Second, check, newProgress(label))
	elapsed := time.Since(start)

	if ctx.Err() != nil {
		fmt.Fprintf(os.Stderr, "\n⚠ Interrupted after %d of %d resolvers\n", len(results), len(targets))
		if len(results) == 0 {
			return errInterrupted
		}
	}
	if sortBy != "" {
		scanner.SortByMetric(results, sortBy)
	}
	if err := scanner.WriteReport(results, outputFile); err != nil {
		return fmt.Errorf("saving the results: %w", err)
	}
	scanner.PrintStats(label, results, elapsed)
	note("results saved to %s", outputFile)
	if !anyPassed(results) {
		if diag := scanner.Diagnostic(label); diag != "" {
			note("first failure: %s", diag)
		}
	}
	return nil
}

func anyPassed(results []scanner.Result) bool {
	for _, r := range results {
		if r.OK {
			return true
		}
	}
	return false
}
