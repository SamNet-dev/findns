package scanner

import (
	"bytes"
	"context"
	"fmt"
	"io"
	"math/rand/v2"
	"net"
	"os/exec"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

// The tunnel clients get ports in [firstPort, firstPort+portCount). They must be
// below the range that systems use for outgoing connections (32768 and up):
// while probeTunnel dials a port there that nothing listens on yet, TCP can pick
// the same port as the source, connect to itself and so block the client.
const (
	firstPort = 20000
	portCount = 12000
)

// nextPort starts at a random place, so that two running findns do not compete
// for the same ports.
var nextPort atomic.Uint32

func init() { nextPort.Store(rand.Uint32N(portCount)) }

// freePort returns a local port that nothing listens on.
func freePort() (int, error) {
	for range portCount {
		port := firstPort + int(nextPort.Add(1)%portCount)
		if !portTaken(port) {
			return port, nil
		}
	}
	return 0, fmt.Errorf("all ports from %d to %d are in use", firstPort, firstPort+portCount-1)
}

// spawnLock keeps clients from starting while portTaken has a listener open. A
// new process has a copy of it until it runs its program, so the port would stay
// open for a moment: the probe connects to it and the client cannot use it.
var spawnLock sync.Mutex

// portTaken reports whether something listens on a local port. Without this
// check another program's answer could make a dead resolver pass, and losing a
// race for the port could make a good one fail.
func portTaken(port int) bool {
	spawnLock.Lock()
	defer spawnLock.Unlock()
	ln, err := net.Listen("tcp", localAddr(port))
	if err != nil {
		return true
	}
	ln.Close()
	return false
}

func localAddr(port int) string {
	return net.JoinHostPort("127.0.0.1", strconv.Itoa(port))
}

// diags holds the first failure message of each step, for the CLI and the TUI.
var diags struct {
	sync.Mutex
	byStep map[string]string
}

// Diagnostic returns the first failure message of a step, or "".
func Diagnostic(step string) string {
	diags.Lock()
	defer diags.Unlock()
	return diags.byStep[step]
}

// ResetDiagnostics clears the stored messages so that a new scan starts clean.
func ResetDiagnostics() {
	diags.Lock()
	defer diags.Unlock()
	diags.byStep = nil
}

func setDiag(step, format string, args ...any) {
	diags.Lock()
	defer diags.Unlock()
	if diags.byStep == nil {
		diags.byStep = make(map[string]string)
	}
	if diags.byStep[step] == "" {
		diags.byStep[step] = fmt.Sprintf(format, args...)
	}
}

// DnsttCheck opens a real DNSTT tunnel through each resolver. mtu caps the size
// of the queries (0 = no cap); it needs a dnstt-client with the -mtu flag.
func DnsttCheck(bin, domain, pubkey string, mtu int) CheckFunc {
	return tunnelClientCheck("e2e/dnstt", bin, dnsttArgs(bin, "-udp", domain, pubkey, mtu))
}

// DoHDnsttCheck is DnsttCheck for DoH resolvers.
func DoHDnsttCheck(bin, domain, pubkey string, mtu int) CheckFunc {
	return tunnelClientCheck("doh/e2e", bin, dnsttArgs(bin, "-doh", domain, pubkey, mtu))
}

func dnsttArgs(bin, transport, domain, pubkey string, mtu int) argsFunc {
	return func(resolver string, port int) []string {
		args := []string{transport, resolver, "-pubkey", pubkey}
		if mtu > 0 && SupportsMTU(bin) {
			args = append(args, "-mtu", strconv.Itoa(mtu))
		}
		return append(args, domain, localAddr(port))
	}
}

var mtuSupport sync.Map // binary path -> func() bool

// SupportsMTU reports whether this dnstt-client has the -mtu flag. The builds on
// the findns release page have it. The original dnstt-client does not, and it
// exits at once if it gets the flag.
func SupportsMTU(bin string) bool {
	f, _ := mtuSupport.LoadOrStore(bin, sync.OnceValue(func() bool {
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		cmd := exec.CommandContext(ctx, bin, "-h")
		cmd.WaitDelay = time.Second
		out, _ := cmd.CombinedOutput()
		return bytes.Contains(out, []byte("-mtu"))
	}))
	return f.(func() bool)()
}

// VaydnsCheck opens a real VayDNS tunnel through each resolver.
func VaydnsCheck(bin, domain, pubkey string, doh bool) CheckFunc {
	step, transport := "e2e/vaydns", "-udp"
	if doh {
		step, transport = "doh/e2e/vaydns", "-doh"
	}
	return tunnelClientCheck(step, bin, func(resolver string, port int) []string {
		return []string{transport, resolver, "-pubkey", pubkey, "-domain", domain, "-listen", localAddr(port)}
	})
}

// SlipstreamCheck opens a real Slipstream tunnel through each resolver.
func SlipstreamCheck(bin, domain, certPath string) CheckFunc {
	return tunnelClientCheck("e2e/slipstream", bin, func(resolver string, port int) []string {
		args := []string{"-d", domain, "-r", resolver, "-l", strconv.Itoa(port)}
		if certPath != "" {
			args = append(args, "--cert", certPath)
		}
		return args
	})
}

type argsFunc func(resolver string, port int) []string

func tunnelClientCheck(step, bin string, buildArgs argsFunc) CheckFunc {
	return func(scan context.Context, target string, timeout time.Duration) (bool, Metrics) {
		resolver := target
		if net.ParseIP(target) != nil {
			resolver = net.JoinHostPort(target, dnsPort)
		}
		var reason string
		for range 3 {
			port, err := freePort()
			if err != nil {
				reason = err.Error()
				break
			}
			args := buildArgs(resolver, port) // may run the client for its flags, so not on the clock
			var ms float64
			var lostPort bool
			ms, reason, lostPort = runTunnelClient(scan, bin, args, port, timeout)
			if reason == "" {
				return true, Metrics{"e2e_ms": ms}
			}
			if !lostPort || scan.Err() != nil {
				break
			}
		}
		if scan.Err() == nil { // otherwise the user stopped the scan
			setDiag(step, "%s: %s", target, reason)
		}
		return false, nil
	}
}

// runTunnelClient starts a client that listens on port and waits for data from
// the far end of the tunnel. It returns the time that took, or why it failed.
// lostPort means that another program took the port before the client did.
func runTunnelClient(scan context.Context, bin string, args []string, port int, timeout time.Duration) (ms float64, reason string, lostPort bool) {
	ctx, cancel := context.WithTimeout(scan, timeout)
	defer cancel()

	// Slipstream logs to stdout, dnstt to stderr. exec uses one goroutine for
	// both if they are the same writer.
	var log tailBuffer
	cmd := exec.CommandContext(ctx, bin, args...)
	cmd.Stdout = &log
	cmd.Stderr = &log
	cmd.WaitDelay = time.Second // a wrapper script may leave children that hold the pipes
	start := time.Now()
	spawnLock.Lock()
	err := cmd.Start()
	spawnLock.Unlock()
	if err != nil {
		return 0, fmt.Sprintf("cannot start %s: %v", bin, err), false
	}
	exited := make(chan struct{})
	probeCtx, stopProbe := context.WithCancel(ctx)
	go func() {
		cmd.Wait()
		close(exited)
		stopProbe()
	}()

	ok := probeTunnel(probeCtx, port)
	elapsed := time.Since(start)
	diedEarly := false
	select {
	case <-exited:
		// The reply cannot be trusted: our client no longer owns the port.
		ok, diedEarly = false, ctx.Err() == nil
	default:
	}
	timedOut := ctx.Err() == context.DeadlineExceeded
	cancel() // kills the client
	<-exited

	switch {
	case ok:
		return roundMs(millis(elapsed)), "", false
	case diedEarly:
		reason, lostPort = "the client exited", portTaken(port)
	case timedOut:
		reason = fmt.Sprintf("no answer through the tunnel within %v", timeout)
	default:
		reason = "the tunnel closed the connection"
	}
	if line := log.lastUsefulLine(); line != "" {
		reason += ": " + line
		lostPort = lostPort || portErrorRegex.MatchString(line)
	}
	return 0, reason, lostPort
}

// probeTunnel connects to the tunnel client and checks that data comes back.
//
// The clients only forward TCP bytes, so whatever we read was sent by the server
// at the far end of the tunnel. That server is usually a SOCKS5 proxy. If it
// accepts us without a password we also ask it to connect somewhere, and any
// reply to that will do, because the server may have no internet access. A
// SOCKS5 proxy that wants a password, or an SSH server that sends its banner,
// proves the tunnel with its first bytes.
func probeTunnel(ctx context.Context, port int) bool {
	var conn net.Conn
	for {
		var err error
		d := net.Dialer{Timeout: 500 * time.Millisecond}
		if conn, err = d.DialContext(ctx, "tcp", localAddr(port)); err == nil {
			break
		}
		select {
		case <-ctx.Done():
			return false
		case <-time.After(50 * time.Millisecond):
		}
	}
	defer conn.Close()
	defer context.AfterFunc(ctx, func() { conn.Close() })()

	// SOCKS5 greeting: version 5, one method, no authentication.
	if _, err := conn.Write([]byte{5, 1, 0}); err != nil {
		return false
	}
	reply := make([]byte, 2)
	if _, err := io.ReadFull(conn, reply); err != nil {
		return false
	}
	if reply[0] != 5 || reply[1] != 0 {
		return true
	}

	// SOCKS5 CONNECT to example.com:80 (version, command, reserved, "domain name").
	const host = "example.com"
	req := append([]byte{5, 1, 0, 3, byte(len(host))}, host...)
	if _, err := conn.Write(append(req, 0, 80)); err != nil {
		return false
	}
	reply = make([]byte, 4)
	_, err := io.ReadFull(conn, reply)
	return err == nil && reply[0] == 5
}

// tailBuffer keeps the last few KB of a client's output.
type tailBuffer struct {
	mu  sync.Mutex
	buf []byte
}

func (t *tailBuffer) Write(p []byte) (int, error) {
	t.mu.Lock()
	defer t.mu.Unlock()
	t.buf = append(t.buf, p...)
	if over := len(t.buf) - 8192; over > 0 {
		t.buf = append(t.buf[:0], t.buf[over:]...)
	}
	return len(p), nil
}

var (
	ansiRegex      = regexp.MustCompile(`\x1b\[[0-9;]*m`)
	problemRegex   = regexp.MustCompile(`(?i)error|fail|invalid|cannot|unable|not defined|panic|missing|refused|denied|only \d+ bytes|no such`)
	portErrorRegex = regexp.MustCompile(`(?i)address (already )?in use|only one usage of each socket address`)
	startupChatter = regexp.MustCompile(`uTLS fingerprint|effective MTU|(begin|end) (session|stream)`)
)

// lastUsefulLine picks the line that best explains a failure: the last one that
// names a problem, or else the last one that is not normal startup output.
func (t *tailBuffer) lastUsefulLine() string {
	t.mu.Lock()
	defer t.mu.Unlock()
	problem, other := "", ""
	for _, line := range strings.Split(ansiRegex.ReplaceAllString(string(t.buf), ""), "\n") {
		line = strings.TrimSpace(line)
		switch {
		case line == "" || startupChatter.MatchString(line):
		case problemRegex.MatchString(line):
			problem = line
		default:
			other = line
		}
	}
	if problem != "" {
		return truncate(problem, 300)
	}
	return truncate(other, 300)
}

func truncate(s string, maxLen int) string {
	s, _, _ = strings.Cut(s, "\n")
	if r := []rune(s); len(r) > maxLen {
		return string(r[:maxLen]) + "..."
	}
	return s
}
