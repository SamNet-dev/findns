package scanner

import (
	"context"
	"fmt"
	"net"
	"os"
	"os/exec"
	"regexp"
	"runtime"
	"strconv"
	"strings"
	"time"

	"github.com/miekg/dns"
)

// Linux and macOS: "rtt min/avg/max/mdev = 4.123/5.456/6.789/..."
var pingAvgRegex = regexp.MustCompile(`= [\d.]+/([\d.]+)/`)

// Windows: "Minimum = 4ms, Maximum = 6ms, Average = 5ms". The words are
// translated, but the average is always the last value.
var pingAvgWindowsRegex = regexp.MustCompile(`= ?(\d+) ?ms`)

func parsePingAvg(output string) (float64, bool) {
	s := ""
	if m := pingAvgRegex.FindStringSubmatch(output); m != nil {
		s = m[1]
	} else if all := pingAvgWindowsRegex.FindAllStringSubmatch(output, -1); len(all) > 0 {
		s = all[len(all)-1][1]
	}
	v, err := strconv.ParseFloat(s, 64)
	return v, err == nil
}

func pingCommand(goos string, count, timeoutSecs int, ip string) (string, []string) {
	n, t := strconv.Itoa(count), strconv.Itoa(timeoutSecs)
	switch goos {
	case "windows":
		return "ping", []string{"-n", n, "-w", t + "000", ip}
	case "darwin":
		if strings.Contains(ip, ":") {
			return "ping6", []string{"-c", n, ip} // ping6 has no per-reply timeout
		}
		return "ping", []string{"-c", n, "-W", t + "000", ip}
	default:
		// No -w here: with a deadline, ping waits for replies instead of
		// sent packets, and a silent host then takes twice as long.
		return "ping", []string{"-c", n, "-W", t, ip}
	}
}

// PingAvailable returns an error if this system has no ping program.
func PingAvailable() error {
	_, err := exec.LookPath("ping")
	return err
}

func PingCheck(count int) CheckFunc {
	return func(ctx context.Context, ip string, timeout time.Duration) (bool, Metrics) {
		if net.ParseIP(ip) == nil {
			return false, nil
		}
		secs := max(int(timeout.Seconds()), 1)
		// Windows waits the whole timeout for every lost reply.
		ctx, cancel := context.WithTimeout(ctx, time.Duration(count*secs+count+2)*time.Second)
		defer cancel()

		name, args := pingCommand(runtime.GOOS, count, secs, ip)
		cmd := exec.CommandContext(ctx, name, args...)
		cmd.Env = append(os.Environ(), "LC_ALL=C")
		cmd.WaitDelay = time.Second
		out, err := cmd.CombinedOutput()
		if avg, ok := parsePingAvg(string(out)); ok {
			return true, Metrics{"ping_ms": avg}
		}
		// Exit code 1 only means "no reply". Anything else is a problem with
		// ping itself, and then every resolver would fail without a reason.
		if exit, ok := err.(*exec.ExitError); err != nil && ctx.Err() == nil && (!ok || exit.ExitCode() > 1) {
			setDiag("ping", "%v: %s", err, truncate(strings.TrimSpace(string(out)), 200))
		}
		return false, nil
	}
}

// ResolveCheck tests whether a resolver returns an address for domain.
func ResolveCheck(domain string, count, ednsSize int) CheckFunc {
	return func(ctx context.Context, ip string, timeout time.Duration) (bool, Metrics) {
		return repeatLatency(ctx, count, func() (time.Duration, bool) {
			r, rtt, err := exchangeUDP(ctx, ip, newQuery(domain, dns.TypeA, ednsSize), timeout)
			if err == nil && ednsRejected(r) {
				r, rtt, err = exchangeUDP(ctx, ip, newQuery(domain, dns.TypeA, 0), timeout)
			}
			return rtt, err == nil && r.Rcode == dns.RcodeSuccess && len(r.Answer) > 0
		})
	}
}

// TunnelCheck tests whether a resolver forwards queries to the tunnel server. It
// asks for a random name below domain, with EDNS0, which is what the tunnel
// clients do. See probeType for slipstream.
func TunnelCheck(domain string, count, ednsSize int, slipstream bool) CheckFunc {
	return func(ctx context.Context, ip string, timeout time.Duration) (bool, Metrics) {
		return repeatLatency(ctx, count, func() (time.Duration, bool) {
			m := newQuery("tun-"+randLabel(8)+"."+domain, probeType(slipstream), ednsSize)
			r, rtt, err := exchangeUDP(ctx, ip, m, timeout)
			return rtt, err == nil && reachedTunnelServer(r, domain)
		})
	}
}

// probeType is the record type to ask a tunnel server for. The clients use TXT,
// but slipstream-server answers a TXT query that is not from its client with
// SERVFAIL or not at all, which looks the same as a dead domain. It answers
// other types with NXDOMAIN.
func probeType(slipstream bool) uint16 {
	if slipstream {
		return dns.TypeA
	}
	return dns.TypeTXT
}

// repeatLatency runs a query count times. One success is enough to pass, and
// resolve_ms is the average over the successes.
func repeatLatency(ctx context.Context, count int, query func() (time.Duration, bool)) (bool, Metrics) {
	var ms []float64
	for i := 0; i < count && ctx.Err() == nil; i++ {
		if d, ok := query(); ok {
			ms = append(ms, millis(d))
		}
	}
	if len(ms) == 0 {
		return false, nil
	}
	return true, Metrics{"resolve_ms": roundMs(average(ms))}
}

// NXDomainCheck tests whether a resolver returns NXDOMAIN for names that do not
// exist. Hijacking resolvers return a forged address instead. One forged answer
// is enough to fail.
func NXDomainCheck(count int) CheckFunc {
	return func(ctx context.Context, ip string, timeout time.Duration) (bool, Metrics) {
		var good, hijacked int
		for i := 0; i < count && ctx.Err() == nil; i++ {
			name := fmt.Sprintf("nxd-%s.invalid", randLabel(12))
			r, _, err := exchangeUDP(ctx, ip, newQuery(name, dns.TypeA, 0), timeout)
			if err != nil {
				continue
			}
			if len(r.Answer) > 0 {
				hijacked++
			} else if r.Rcode == dns.RcodeNameError {
				good++
			}
		}
		ok := hijacked == 0 && good >= max(1, count*3/4)
		return ok, Metrics{"nxdomain_ok": float64(good), "hijack": float64(hijacked)}
	}
}

// EDNSCheck finds the largest EDNS0 buffer size, up to maxSize, that a resolver
// accepts: it must answer with an EDNS0 record of its own, not with an error or a
// truncated reply. The replies are small, so this does not prove that a reply of
// that size gets through the network.
func EDNSCheck(domain string, count, maxSize int, slipstream bool) CheckFunc {
	sizes := []int{maxSize}
	for _, s := range []int{4096, 1452, 1232, 900, 512} {
		if s < maxSize {
			sizes = append(sizes, s)
		}
	}
	return func(ctx context.Context, ip string, timeout time.Duration) (bool, Metrics) {
		for _, size := range sizes {
			good := 0
			for i := 0; i < count && ctx.Err() == nil; i++ {
				m := newQuery("edns-"+randLabel(8)+"."+domain, probeType(slipstream), size)
				r, _, err := exchangeUDP(ctx, ip, m, timeout)
				if err == nil && !r.Truncated && r.IsEdns0() != nil &&
					(r.Rcode == dns.RcodeSuccess || r.Rcode == dns.RcodeNameError) {
					good++
				}
			}
			if good >= max(1, count/2) {
				return true, Metrics{"edns_max": float64(size)}
			}
		}
		return false, nil
	}
}
