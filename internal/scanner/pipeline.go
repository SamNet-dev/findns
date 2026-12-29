package scanner

import (
	"errors"
	"fmt"
	"os"
	"regexp"
	"strings"
	"time"

	"github.com/SamNet-dev/findns/internal/binutil"
	"github.com/miekg/dns"
)

// Options are the settings of a full scan. The CLI and the TUI share them.
type Options struct {
	Domain string
	Pubkey string // enables the e2e test with dnstt-client, or vaydns-client if Vaydns is set
	Cert   string // enables the e2e test with slipstream-client
	Vaydns bool
	DoH    bool

	Workers    int
	Timeout    int // seconds
	Count      int
	E2ETimeout int // seconds

	SkipPing     bool
	SkipNXDomain bool
	EDNS         bool
	EDNSSize     int
	QuerySize    int // cap on the queries of dnstt-client, 0 = no cap
}

func DefaultOptions() Options {
	return Options{Workers: 50, Timeout: 3, Count: 3, E2ETimeout: 30, EDNSSize: 1232, QuerySize: 50}
}

// CheckRange returns an error unless lo <= v <= hi.
func CheckRange(name string, v, lo, hi int) error {
	if v < lo || v > hi {
		return fmt.Errorf("%s must be between %d and %d (got %d)", name, lo, hi, v)
	}
	return nil
}

func CheckLimits(workers, timeout, count, e2eTimeout int) error {
	return errors.Join(
		CheckRange("workers", workers, 1, 10000),
		CheckRange("timeout", timeout, 1, 600),
		CheckRange("count", count, 1, 100),
		CheckRange("e2e timeout", e2eTimeout, 1, 3600),
	)
}

func CheckEDNSSize(size int) error {
	return CheckRange("EDNS size", size, 512, 65535)
}

func CheckQuerySize(size int) error {
	if size == 0 {
		return nil
	}
	if err := CheckRange("query size", size, 30, 65535); err != nil {
		return fmt.Errorf("%w; use 0 for no limit", err)
	}
	return nil
}

var pubkeyRegex = regexp.MustCompile(`^[0-9a-fA-F]{64}$`)

func CheckPubkey(key string) error {
	if !pubkeyRegex.MatchString(key) {
		return fmt.Errorf("the public key must be 64 hex digits (got %d characters); copy it from server.pub", len(key))
	}
	return nil
}

func CheckDomain(domain string) error {
	_, ok := dns.IsDomainName(domain)
	if !ok || strings.ContainsAny(domain, " /:@\\") || strings.Trim(domain, ".") == "" {
		return fmt.Errorf("%q is not a domain name; it should look like t.example.com", domain)
	}
	return nil
}

func CheckCert(path string) error {
	if info, err := os.Stat(path); err != nil {
		return fmt.Errorf("certificate: %w", err)
	} else if info.IsDir() {
		return fmt.Errorf("certificate: %s is a folder", path)
	}
	return nil
}

// Validate rejects settings that would fail every resolver, and combinations in
// which a requested test would not run.
func (o Options) Validate() error {
	errs := []error{
		CheckLimits(o.Workers, o.Timeout, o.Count, o.E2ETimeout),
		CheckEDNSSize(o.EDNSSize),
		CheckQuerySize(o.QuerySize),
	}
	if o.Domain != "" {
		errs = append(errs, CheckDomain(o.Domain))
	} else if o.Pubkey != "" || o.Cert != "" || o.EDNS {
		errs = append(errs, errors.New("the EDNS and e2e tests need a tunnel domain"))
	}
	if o.Pubkey != "" {
		errs = append(errs, CheckPubkey(o.Pubkey))
	} else if o.Vaydns {
		errs = append(errs, errors.New("the VayDNS test needs the public key of the server"))
	}
	if o.Cert != "" {
		errs = append(errs, CheckCert(o.Cert))
	}
	if o.DoH && o.Cert != "" {
		errs = append(errs, errors.New("the Slipstream test does not support DoH"))
	}
	if o.DoH && o.EDNS {
		errs = append(errs, errors.New("the EDNS test is only for UDP resolvers"))
	}
	return errors.Join(errs...)
}

// Pipeline is the list of steps for a scan.
type Pipeline struct {
	Steps    []Step
	Binaries []string // paths of the tunnel clients that the steps run
	Notes    []string // settings that could not be applied
}

// Build validates the options, finds the tunnel clients and returns the steps.
func (o Options) Build() (Pipeline, error) {
	var p Pipeline
	if err := o.Validate(); err != nil {
		return p, err
	}
	find := func(name string) (string, error) {
		bin, err := binutil.Find(name)
		if err == nil {
			p.Binaries = append(p.Binaries, bin)
		}
		return bin, err
	}
	timeout := time.Duration(o.Timeout) * time.Second
	e2eTimeout := time.Duration(o.E2ETimeout) * time.Second
	add := func(name, sortBy string, timeout time.Duration, check CheckFunc) {
		p.Steps = append(p.Steps, Step{Name: name, Timeout: timeout, Check: check, SortBy: sortBy})
	}

	// A tunnel domain has no A record, so with a domain the tunnel step takes the
	// place of the plain resolve step.
	switch {
	case o.DoH && o.Domain == "":
		add("doh/resolve", "resolve_ms", timeout, DoHResolveCheck("google.com", o.Count))
	case o.DoH:
		add("doh/resolve/tunnel", "resolve_ms", timeout, DoHTunnelCheck(o.Domain, o.Count))
	default:
		if !o.SkipPing {
			if err := PingAvailable(); err != nil {
				p.Notes = append(p.Notes, "this system has no ping program: skipping the ping step")
			} else {
				add("ping", "ping_ms", timeout, PingCheck(o.Count))
			}
		}
		if o.Domain == "" {
			add("resolve", "resolve_ms", timeout, ResolveCheck("google.com", o.Count, o.EDNSSize))
		}
		if !o.SkipNXDomain {
			add("nxdomain", "hijack", timeout, NXDomainCheck(o.Count))
		}
		if o.EDNS {
			add("edns", "edns_max", timeout, EDNSCheck(o.Domain, o.Count, o.EDNSSize, o.Cert != ""))
		}
		if o.Domain != "" {
			add("resolve/tunnel", "resolve_ms", timeout, TunnelCheck(o.Domain, o.Count, o.EDNSSize, o.Cert != ""))
		}
	}

	if o.Pubkey != "" && o.Vaydns {
		bin, err := find("vaydns-client")
		if err != nil {
			return p, err
		}
		name := "e2e/vaydns"
		if o.DoH {
			name = "doh/e2e/vaydns"
		}
		add(name, "e2e_ms", e2eTimeout, VaydnsCheck(bin, o.Domain, o.Pubkey, o.DoH))
	} else if o.Pubkey != "" {
		bin, err := find("dnstt-client")
		if err != nil {
			return p, err
		}
		if o.QuerySize > 0 && !SupportsMTU(bin) {
			p.Notes = append(p.Notes, NoMTUNote)
		}
		if o.DoH {
			add("doh/e2e", "e2e_ms", e2eTimeout, DoHDnsttCheck(bin, o.Domain, o.Pubkey, o.QuerySize))
		} else {
			add("e2e/dnstt", "e2e_ms", e2eTimeout, DnsttCheck(bin, o.Domain, o.Pubkey, o.QuerySize))
		}
	}
	if o.Cert != "" {
		bin, err := find("slipstream-client")
		if err != nil {
			return p, err
		}
		add("e2e/slipstream", "e2e_ms", e2eTimeout, SlipstreamCheck(bin, o.Domain, o.Cert))
	}
	return p, nil
}

const NoMTUNote = "this dnstt-client has no -mtu flag, so the query size cap is not used; the dnstt-client from the findns release page has it"
