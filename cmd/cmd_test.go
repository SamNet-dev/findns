package main

import (
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/spf13/cobra"
)

var key = strings.Repeat("ab", 32)

func TestSteps(t *testing.T) {
	dir := t.TempDir()
	t.Setenv("PATH", dir)
	t.Chdir(dir)
	build := func(raw string) (time.Duration, string, error) {
		cfg, err := parseStepFlag(raw)
		if err != nil {
			return 0, "", err
		}
		s, err := buildStep(cfg, chainOptions{ednsSize: 1232, querySize: 50})
		return s.Timeout, s.SortBy, err
	}
	for _, bad := range []string{
		"", ":", "nope", "resolve", "resolve:domain", "resolve:domain=", "resolve:=x", "resolve:domain=a b",
		"resolve:domain=x.y,pubkey=1", "nxdomain:count=0", "nxdomain:count=x", "nxdomain:timeout=-1", "nxdomain:domain=x.y",
		"e2e/dnstt:domain=x.y", "e2e/dnstt:domain=x.y,pubkey=abc", "e2e/slipstream:domain=x.y,cert=/nope",
	} {
		if _, _, err := build(bad); err == nil {
			t.Errorf("%q: accepted", bad)
		}
	}
	if _, _, err := build("e2e/dnstt:domain=x.y,pubkey=" + key); err == nil || !strings.Contains(err.Error(), "not found") {
		t.Errorf("missing client: %v", err)
	}
	for _, name := range []string{"dnstt-client", "vaydns-client", "slipstream-client"} {
		os.WriteFile(filepath.Join(dir, name), []byte("#!/bin/true\n"), 0o755)
		os.WriteFile(filepath.Join(dir, name+".exe"), nil, 0o755)
	}
	for raw, want := range map[string]struct {
		timeout time.Duration
		sort    string
	}{
		"nxdomain":                                {3 * time.Second, "hijack"},
		" resolve : domain = x.y , timeout = 7 ":  {7 * time.Second, "resolve_ms"},
		"edns:domain=x.y":                         {3 * time.Second, "edns_max"},
		"doh/resolve/tunnel:domain=x.y,count=1":   {3 * time.Second, "resolve_ms"},
		"doh/e2e/vaydns:domain=x.y,pubkey=" + key: {30 * time.Second, "e2e_ms"},
		"e2e/dnstt:domain=x.y,pubkey=" + key:      {30 * time.Second, "e2e_ms"},
		"e2e/slipstream:domain=x.y":               {30 * time.Second, "e2e_ms"},
	} {
		timeout, sort, err := build(raw)
		if err != nil || timeout != want.timeout || sort != want.sort {
			t.Errorf("%q: %v %q %v", raw, timeout, sort, err)
		}
	}
	for name := range stepParams {
		if stepDescriptions[name] == "" {
			t.Errorf("no description for %s", name)
		}
	}
}

func TestLoadCIDRs(t *testing.T) {
	file := filepath.Join(t.TempDir(), "r.txt")
	os.WriteFile(file, []byte("\ufeff# list\r\n10.0.0.0/30 # x\r\n\r\n10.0.0.0/29\r\n2001:db8::/32\r\n"), 0o644)
	got, err := loadCIDRs([]string{"10.1.1.1"}, file)
	want := []string{"10.1.1.1", "10.0.0.1", "10.0.0.2", "10.0.0.3", "10.0.0.4", "10.0.0.5", "10.0.0.6"}
	if err != nil || !slices.Equal(got, want) {
		t.Errorf("%v %v", got, err)
	}
	for _, bad := range []string{"1.1.1", "1.1.1.0/33", "0.0.0.0/0", "10.0.0.0/12", "2001:db8::/126", ""} {
		if _, err := loadCIDRs([]string{bad}, ""); err == nil {
			t.Errorf("%q: accepted", bad)
		}
	}
	if _, err := loadCIDRs(nil, "/nope"); err == nil {
		t.Error("missing file: accepted")
	}
}

func TestDoHURLs(t *testing.T) {
	md := "| [Quad9](https://quad9.net) | https://dns.quad9.net/dns-query <br> `https://doh.x.org/a/b/dns-query`, " +
		"[y](https://y.net:8443/dns-query) | https://z.org/dns-query{?dns} https://github.com/x/dns-query-tool"
	got := findDoHURLs(md)
	if !slices.Equal(got, []string{"https://dns.quad9.net/dns-query", "https://doh.x.org/a/b/dns-query",
		"https://y.net:8443/dns-query", "https://z.org/dns-query"}) {
		t.Errorf("%q", got)
	}
}

func TestStrayArguments(t *testing.T) {
	rejectArgs(rootCmd)
	var check func(*cobra.Command)
	check = func(c *cobra.Command) {
		for _, sub := range c.Commands() {
			if err := sub.ValidateArgs([]string{"list.txt"}); err == nil {
				t.Errorf("%q accepts a stray argument", sub.CommandPath())
			}
			check(sub)
		}
	}
	check(rootCmd)
}

func TestHelpers(t *testing.T) {
	for n, want := range map[int]string{0: "0", 999: "999", 1000: "1,000", 10815490: "10,815,490"} {
		if got := formatNum(n); got != want {
			t.Error(n, got)
		}
	}
	for _, pct := range []int{0, 50, 100} {
		progressBar(pct, 20)
		miniProgressBar(pct, 10)
	}
	if err := writeLines("/nope/x", nil); err == nil {
		t.Error("no error for a missing folder")
	}
}
