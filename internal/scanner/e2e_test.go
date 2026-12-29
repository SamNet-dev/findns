package scanner

import (
	"context"
	"fmt"
	"io"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"
)

// The test binary plays the role of the tunnel client: see fakeClient.
func TestMain(m *testing.M) {
	if mode := os.Getenv("FAKE_CLIENT"); mode != "" {
		fakeClient(mode)
		os.Exit(0)
	}
	os.Exit(m.Run())
}

// fakeClient listens like dnstt-client and lets a pretended server answer.
func fakeClient(mode string) {
	args := strings.Join(os.Args[1:], " ")
	if args == "-h" {
		if mode != "nomtu" {
			fmt.Println("  -mtu int")
		}
		return
	}
	if mode == "nomtu" && strings.Contains(args, "-mtu") {
		fmt.Fprintln(os.Stderr, "flag provided but not defined: -mtu\nUsage:\n  dnstt-client ...")
		os.Exit(2)
	}
	fmt.Fprintln(os.Stderr, "2026/01/01 uTLS fingerprint Chrome 120")
	switch mode {
	case "exit":
		fmt.Println("Error: Failed to read cert /nope") // slipstream logs to stdout
		os.Exit(1)
	case "nolisten":
		time.Sleep(time.Minute)
	}
	addr := os.Args[len(os.Args)-1]
	if f := os.Getenv("FAKE_LOSES_PORT"); f != "" {
		if _, err := os.Stat(f); err != nil {
			os.WriteFile(f, nil, 0o644)
			// Leave a process behind that owns the port for a while.
			cmd := exec.Command(os.Args[0], addr)
			cmd.Env = append(os.Environ(), "FAKE_CLIENT=holdport")
			cmd.Start()
			for {
				if c, err := net.Dial("tcp", addr); err == nil {
					c.Close()
					os.Exit(1)
				}
				time.Sleep(10 * time.Millisecond)
			}
		}
	}
	if mode == "holdport" {
		time.AfterFunc(500*time.Millisecond, func() { os.Exit(0) })
	}
	ln, err := net.Listen("tcp", addr)
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
	if f := os.Getenv("FAKE_PIDS"); f != "" {
		os.WriteFile(filepath.Join(f, strconv.Itoa(os.Getpid())), nil, 0o644)
	}
	for {
		c, err := ln.Accept()
		if err != nil {
			return
		}
		go func() {
			defer c.Close()
			buf := make([]byte, 100)
			switch mode {
			case "ssh":
				c.Write([]byte("SSH-2.0-OpenSSH_9.6\r\n"))
				time.Sleep(time.Second)
			case "auth":
				io.ReadFull(c, buf[:3])
				c.Write([]byte{5, 0xff})
			case "dead":
				time.Sleep(time.Minute)
			case "close":
			case "greetonly":
				io.ReadFull(c, buf[:3])
				c.Write([]byte{5, 0})
				time.Sleep(time.Minute)
			default:
				io.ReadFull(c, buf[:3])
				c.Write([]byte{5, 0})
				c.Read(buf)
				c.Write([]byte{5, 1, 0, 1, 0, 0, 0, 0, 0, 0}) // "general failure" is still an answer
			}
		}()
	}
}

func fakeBin(t *testing.T, mode string) string {
	t.Helper()
	t.Setenv("FAKE_CLIENT", mode)
	t.Setenv("GORACE", "atexit_sleep_ms=0") // or each fake client takes a second to exit
	exe, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	// A path of its own, because the -mtu answer is cached per path.
	link := filepath.Join(t.TempDir(), "client-"+mode)
	if runtime.GOOS == "windows" {
		link += ".exe"
	}
	if err := os.Symlink(exe, link); err != nil {
		t.Skip("no symlinks here:", err)
	}
	return link
}

func TestTunnelClient(t *testing.T) {
	for _, tt := range []struct {
		mode string
		want bool
		diag string
	}{
		{"socks", true, ""},
		{"nomtu", true, ""},
		{"ssh", true, ""},
		{"auth", true, ""},
		{"dead", false, "no answer through the tunnel within"},
		{"greetonly", false, "no answer through the tunnel within"},
		{"nolisten", false, "no answer through the tunnel within"},
		{"close", false, "closed the connection"},
		{"exit", false, "the client exited: Error: Failed to read cert /nope"},
	} {
		t.Run(tt.mode, func(t *testing.T) {
			ResetDiagnostics()
			bin := fakeBin(t, tt.mode)
			timeout := 10 * time.Second
			if !tt.want {
				timeout = 700 * time.Millisecond
			}
			ok, m := DnsttCheck(bin, "t.x", "aa", 50)(context.Background(), "127.0.0.9", timeout)
			if ok != tt.want || ok != (m["e2e_ms"] > 0) {
				t.Fatalf("got %v %v; %s", ok, m, Diagnostic("e2e/dnstt"))
			}
			if d := Diagnostic("e2e/dnstt"); !strings.Contains(d, tt.diag) || (tt.diag == "") != (d == "") {
				t.Errorf("diagnostic %q, want %q", d, tt.diag)
			}
		})
	}
}

func TestMissingClient(t *testing.T) {
	ResetDiagnostics()
	if ok, _ := DnsttCheck("/nope", "t.x", "aa", 0)(context.Background(), "127.0.0.9", time.Second); ok {
		t.Fatal("passed without a client")
	}
	if d := Diagnostic("e2e/dnstt"); !strings.Contains(d, "cannot start") {
		t.Errorf("diagnostic %q", d)
	}
}

// Another SOCKS proxy on the port must not make a dead resolver pass, and must
// be reported so that the check runs again on another port.
func TestLostPort(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func() {
				time.Sleep(300 * time.Millisecond) // a tunnel is never faster than the client's bind error
				c.Write([]byte{5, 0, 5, 0, 0, 1})
			}()
		}
	}()
	port := ln.Addr().(*net.TCPAddr).Port
	_, reason, lost := runTunnelClient(context.Background(), fakeBin(t, "socks"), []string{localAddr(port)}, port, 10*time.Second)
	if reason == "" || !lost {
		t.Errorf("reason %q, lost port: %v", reason, lost)
	}

	// The first run of this client loses its port, the second one does not.
	marker := filepath.Join(t.TempDir(), "ran")
	t.Setenv("FAKE_LOSES_PORT", marker)
	defer time.Sleep(time.Second) // let the process that holds the port end: Windows cannot delete a running program
	ok, _ := DnsttCheck(fakeBin(t, "socks"), "t.x", "aa", 0)(context.Background(), "127.0.0.9", 10*time.Second)
	if _, err := os.Stat(marker); !ok || err != nil {
		t.Errorf("passed: %v, first run: %v", ok, err)
	}
}

func running(pid int) bool {
	p, err := os.FindProcess(pid)
	if err != nil {
		return false // only Windows finds out here
	}
	defer p.Release()
	return runtime.GOOS == "windows" || p.Signal(syscall.Signal(0)) == nil
}

func TestCancelKillsClients(t *testing.T) {
	dir := t.TempDir()
	t.Setenv("FAKE_PIDS", dir)
	bin := fakeBin(t, "dead")
	ctx, cancel := context.WithCancel(context.Background())
	ips := []string{"127.0.0.1", "127.0.0.2", "127.0.0.3", "127.0.0.4"}
	go func() {
		for i := 0; i < 200; i++ {
			if f, _ := os.ReadDir(dir); len(f) == 3 {
				break
			}
			time.Sleep(50 * time.Millisecond)
		}
		cancel()
	}()
	results := RunPool(ctx, ips, 3, time.Minute, DnsttCheck(bin, "t.x", "aa", 0), nil)
	if len(results) != 0 {
		t.Errorf("cut short checks were reported: %v", results)
	}
	files, _ := os.ReadDir(dir)
	if len(files) != 3 {
		t.Fatalf("%d clients started", len(files))
	}
	for _, f := range files {
		if pid, _ := strconv.Atoi(f.Name()); running(pid) {
			t.Errorf("client %s is still running", f.Name())
		}
	}
}
