package scanner

import (
	"context"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/miekg/dns"
)

const second = time.Second

// serveUDP starts a DNS server on 127.0.0.1 and points the scanner at its port.
func serveUDP(t *testing.T, h dns.HandlerFunc) string {
	t.Helper()
	pc, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	srv := &dns.Server{PacketConn: pc, Handler: h}
	go srv.ActivateAndServe()
	old := dnsPort
	_, dnsPort, _ = net.SplitHostPort(pc.LocalAddr().String())
	t.Cleanup(func() { srv.Shutdown(); dnsPort = old })
	return "127.0.0.1"
}

func rr(t *testing.T, s string) dns.RR {
	t.Helper()
	r, err := dns.NewRR(s)
	if err != nil {
		t.Fatal(err)
	}
	return r
}

func replyWith(rcode int, edit func(q, m *dns.Msg)) dns.HandlerFunc {
	return func(w dns.ResponseWriter, q *dns.Msg) {
		m := new(dns.Msg)
		m.SetRcode(q, rcode)
		if edit != nil {
			edit(q, m)
		}
		w.WriteMsg(m)
	}
}

func TestTunnelCheck(t *testing.T) {
	const domain = "t.example.com"
	soa := func(zone string) func(q, m *dns.Msg) {
		return func(q, m *dns.Msg) {
			m.Ns = append(m.Ns, rr(t, zone+" 60 IN SOA ns.x. h.x. 1 1 1 1 1"))
		}
	}
	tests := []struct {
		name string
		h    dns.HandlerFunc
		want bool
	}{
		{"dnstt NXDOMAIN without SOA", replyWith(dns.RcodeNameError, nil), true},
		{"empty NOERROR without SOA", replyWith(dns.RcodeSuccess, nil), true},
		{"SOA of the tunnel zone itself", replyWith(dns.RcodeNameError, soa(domain+".")), true},
		{"TXT answer", replyWith(dns.RcodeSuccess, func(q, m *dns.Msg) {
			m.Answer = append(m.Answer, rr(t, q.Question[0].Name+" 60 IN TXT x"))
		}), true},
		{"not delegated: SOA of the parent", replyWith(dns.RcodeNameError, soa("example.com.")), false},
		{"not delegated: SOA in other case", replyWith(dns.RcodeNameError, soa("EXAMPLE.com.")), false},
		{"domain does not exist: SOA of the root", replyWith(dns.RcodeNameError, soa(".")), false},
		{"NODATA from the parent", replyWith(dns.RcodeSuccess, soa("example.com.")), false},
		{"forged A record", replyWith(dns.RcodeSuccess, func(q, m *dns.Msg) {
			m.Answer = append(m.Answer, rr(t, q.Question[0].Name+" 60 IN A 10.10.34.34"))
		}), false},
		{"referral", replyWith(dns.RcodeSuccess, func(q, m *dns.Msg) {
			m.Ns = append(m.Ns, rr(t, ". 60 IN NS a.root-servers.net."))
		}), false},
		{"SERVFAIL", replyWith(dns.RcodeServerFailure, nil), false},
		{"REFUSED", replyWith(dns.RcodeRefused, nil), false},
		{"FORMERR", replyWith(dns.RcodeFormatError, nil), false},
		{"NOTIMP", replyWith(dns.RcodeNotImplemented, nil), false},
		{"echo of the query", func(w dns.ResponseWriter, q *dns.Msg) { w.WriteMsg(q) }, false},
		{"reply to another question", replyWith(dns.RcodeNameError, func(q, m *dns.Msg) {
			m.Question[0].Name = "other.example."
		}), false},
		{"garbage", func(w dns.ResponseWriter, q *dns.Msg) { w.Write([]byte("hello")) }, false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			ip := serveUDP(t, tt.h)
			ok, m := TunnelCheck(domain, 1, 1232, false)(context.Background(), ip, 300*time.Millisecond)
			if ok != tt.want {
				t.Fatalf("UDP: got %v, want %v", ok, tt.want)
			}
			if _, has := m["resolve_ms"]; has != ok {
				t.Errorf("metrics %v do not fit the result", m)
			}
			url := serveDoH(t, tt.h)
			if ok, _ := DoHTunnelCheck(domain, 1)(context.Background(), url, second); ok != tt.want {
				t.Errorf("DoH: got %v, want %v", ok, tt.want)
			}
		})
	}
}

// slipstream-server answers a foreign TXT query with SERVFAIL, other types with
// NXDOMAIN.
func TestSlipstreamProbe(t *testing.T) {
	ip := serveUDP(t, func(w dns.ResponseWriter, q *dns.Msg) {
		rcode := dns.RcodeNameError
		if q.Question[0].Qtype == dns.TypeTXT {
			rcode = dns.RcodeServerFailure
		}
		replyWith(rcode, func(q, m *dns.Msg) { m.SetEdns0(1232, false) })(w, q)
	})
	for _, slipstream := range []bool{true, false} {
		if ok, _ := TunnelCheck("t.x", 1, 1232, slipstream)(context.Background(), ip, second); ok != slipstream {
			t.Errorf("tunnel check with slipstream=%v: got %v", slipstream, ok)
		}
		if ok, _ := EDNSCheck("t.x", 1, 1232, slipstream)(context.Background(), ip, second); ok != slipstream {
			t.Errorf("EDNS check with slipstream=%v: got %v", slipstream, ok)
		}
	}
	forged := serveUDP(t, replyWith(dns.RcodeSuccess, func(q, m *dns.Msg) {
		m.Answer = append(m.Answer, rr(t, q.Question[0].Name+" 60 IN A 10.10.34.34"))
	}))
	if ok, _ := TunnelCheck("t.x", 1, 1232, true)(context.Background(), forged, second); ok {
		t.Error("a forged A record passed")
	}
}

func TestTunnelCheckSendsOneQueryPerAttempt(t *testing.T) {
	var n atomic.Int32
	ip := serveUDP(t, func(w dns.ResponseWriter, q *dns.Msg) {
		n.Add(1)
		if o := q.IsEdns0(); o == nil || o.UDPSize() != 900 {
			t.Errorf("EDNS size is not 900: %v", o)
		}
		replyWith(dns.RcodeNameError, nil)(w, q)
	})
	if ok, _ := TunnelCheck("t.x", 3, 900, false)(context.Background(), ip, second); !ok || n.Load() != 3 {
		t.Fatalf("ok=%v after %d queries, want 3", ok, n.Load())
	}
}

func TestResolveCheck(t *testing.T) {
	answer := func(q, m *dns.Msg) { m.Answer = append(m.Answer, rr(t, q.Question[0].Name+" 60 IN A 1.2.3.4")) }
	noEDNS := func(w dns.ResponseWriter, q *dns.Msg) {
		if q.IsEdns0() != nil {
			replyWith(dns.RcodeFormatError, func(q, m *dns.Msg) { m.Question = nil })(w, q)
			return
		}
		replyWith(dns.RcodeSuccess, answer)(w, q)
	}
	var n atomic.Int32
	flaky := func(w dns.ResponseWriter, q *dns.Msg) {
		if n.Add(1) == 3 {
			replyWith(dns.RcodeSuccess, answer)(w, q)
		}
	}
	for name, tt := range map[string]struct {
		h    dns.HandlerFunc
		want bool
	}{
		"good":         {replyWith(dns.RcodeSuccess, answer), true},
		"without EDNS": {noEDNS, true},
		"one of three": {flaky, true},
		"empty":        {replyWith(dns.RcodeSuccess, nil), false},
		"NXDOMAIN":     {replyWith(dns.RcodeNameError, nil), false},
	} {
		ip := serveUDP(t, tt.h)
		if ok, _ := ResolveCheck("google.com", 3, 1232)(context.Background(), ip, 150*time.Millisecond); ok != tt.want {
			t.Errorf("%s: got %v", name, ok)
		}
	}
}

func TestNXDomainCheck(t *testing.T) {
	var n atomic.Int32
	forged := func(q, m *dns.Msg) { m.Answer = append(m.Answer, rr(t, q.Question[0].Name+" 60 IN A 10.10.34.34")) }
	oneInThree := func(w dns.ResponseWriter, q *dns.Msg) {
		if n.Add(1)%3 == 0 {
			replyWith(dns.RcodeSuccess, forged)(w, q)
			return
		}
		replyWith(dns.RcodeNameError, nil)(w, q)
	}
	for name, tt := range map[string]struct {
		h    dns.HandlerFunc
		want bool
	}{
		"honest":             {replyWith(dns.RcodeNameError, nil), true},
		"hijacks everything": {replyWith(dns.RcodeSuccess, forged), false},
		"hijacks one in 3":   {oneInThree, false},
		"empty NOERROR":      {replyWith(dns.RcodeSuccess, nil), false},
	} {
		ip := serveUDP(t, tt.h)
		if ok, m := NXDomainCheck(3)(context.Background(), ip, second); ok != tt.want {
			t.Errorf("%s: got %v %v", name, ok, m)
		}
	}
}

func TestEDNSCheck(t *testing.T) {
	upTo := func(limit uint16) dns.HandlerFunc {
		return func(w dns.ResponseWriter, q *dns.Msg) {
			o := q.IsEdns0()
			if o == nil || o.UDPSize() > limit {
				replyWith(dns.RcodeFormatError, nil)(w, q)
				return
			}
			replyWith(dns.RcodeNameError, func(q, m *dns.Msg) { m.SetEdns0(limit, false) })(w, q)
		}
	}
	for name, tt := range map[string]struct {
		h    dns.HandlerFunc
		max  int
		want float64
	}{
		"full size":      {upTo(1232), 1232, 1232},
		"custom size":    {upTo(4096), 2000, 2000},
		"only 900":       {upTo(900), 1232, 900},
		"rejects EDNS":   {upTo(0), 1232, 0},
		"ignores EDNS":   {replyWith(dns.RcodeNameError, nil), 1232, 0},
		"always too big": {replyWith(dns.RcodeSuccess, func(q, m *dns.Msg) { m.SetEdns0(1232, false); m.Truncated = true }), 1232, 0},
	} {
		ip := serveUDP(t, tt.h)
		ok, m := EDNSCheck("t.x", 2, tt.max, false)(context.Background(), ip, second)
		if ok != (tt.want > 0) || m["edns_max"] != tt.want {
			t.Errorf("%s: got %v %v, want %v", name, ok, m, tt.want)
		}
	}
}

func TestCancelStopsQueryAtOnce(t *testing.T) {
	ip := serveUDP(t, func(dns.ResponseWriter, *dns.Msg) {})
	ctx, cancel := context.WithCancel(context.Background())
	time.AfterFunc(50*time.Millisecond, cancel)
	start := time.Now()
	TunnelCheck("t.x", 3, 1232, false)(ctx, ip, 10*second)
	if d := time.Since(start); d > second {
		t.Fatalf("took %v", d)
	}
}

// dohWriter lets the UDP handlers above answer over HTTP too.
type dohWriter struct {
	dns.ResponseWriter
	w http.ResponseWriter
}

func (d dohWriter) WriteMsg(m *dns.Msg) error {
	b, err := m.Pack()
	if err == nil {
		_, err = d.w.Write(b)
	}
	return err
}
func (d dohWriter) Write(b []byte) (int, error) { return d.w.Write(b) }

func serveDoH(t *testing.T, h dns.HandlerFunc) string {
	t.Helper()
	srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.ProtoMajor != 2 {
			w.WriteHeader(http.StatusHTTPVersionNotSupported) // like Quad9
			return
		}
		body, _ := io.ReadAll(r.Body)
		q := new(dns.Msg)
		if err := q.Unpack(body); err != nil || r.Header.Get("Content-Type") != "application/dns-message" {
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		h(dohWriter{w: w}, q)
	}))
	srv.EnableHTTP2 = true
	srv.StartTLS()
	tr := dohHTTPClient.Transport.(*http.Transport)
	tr.CloseIdleConnections()
	old := tr.TLSClientConfig
	clone := tr.Clone()
	clone.TLSClientConfig = srv.Client().Transport.(*http.Transport).TLSClientConfig.Clone()
	clone.TLSClientConfig.NextProtos = nil
	dohHTTPClient.Transport = clone
	t.Cleanup(func() { srv.Close(); tr.TLSClientConfig = old; dohHTTPClient.Transport = tr })
	return srv.URL + "/dns-query"
}

func TestDoHResolveCheck(t *testing.T) {
	url := serveDoH(t, replyWith(dns.RcodeSuccess, func(q, m *dns.Msg) {
		m.Id = 0 // allowed by RFC 8484
		m.Answer = append(m.Answer, rr(t, q.Question[0].Name+" 60 IN A 1.2.3.4"))
	}))
	if ok, _ := DoHResolveCheck("google.com", 1)(context.Background(), url, second); !ok {
		t.Error("a good HTTP/2 server failed")
	}
	for _, bad := range []string{"1.1.1.1", "", "https://127.0.0.1:1/dns-query", "https://%zz"} {
		if ok, _ := DoHResolveCheck("google.com", 1)(context.Background(), bad, second); ok {
			t.Errorf("%q passed", bad)
		}
	}
}

func TestPing(t *testing.T) {
	for name, tt := range map[string]struct {
		out  string
		want float64
		ok   bool
	}{
		"iputils":      {"rtt min/avg/max/mdev = 4.123/5.456/6.789/0.1 ms", 5.456, true},
		"busybox":      {"round-trip min/avg/max = 0.045/0.050/0.060 ms", 0.05, true},
		"macOS":        {"round-trip min/avg/max/stddev = 1.0/2.5/3.0/0.2 ms", 2.5, true},
		"Windows":      {"Reply from 1.1.1.1: bytes=32 time=6ms TTL=57\n Minimum = 4ms, Maximum = 6ms, Average = 5ms", 5, true},
		"Windows LAN":  {"Minimum = 0ms, Maximum = 0ms, Average = 0ms", 0, true},
		"Windows de":   {"Minimum = 4ms, Maximum = 6ms, Mittelwert = 5ms", 5, true},
		"Windows ru":   {"Минимальное = 4мсек, Максимальное = 6 мсек, Среднее = 5 мсек", 0, false},
		"no reply":     {"3 packets transmitted, 0 received, 100% packet loss, time 2003ms", 0, false},
		"Windows lost": {"Packets: Sent = 3, Received = 0, Lost = 3 (100% loss),", 0, false},
	} {
		if v, ok := parsePingAvg(tt.out); v != tt.want || ok != tt.ok {
			t.Errorf("%s: got %v %v", name, v, ok)
		}
	}
	if name, args := pingCommand("windows", 3, 2, "1.1.1.1"); name+" "+strings.Join(args, " ") != "ping -n 3 -w 2000 1.1.1.1" {
		t.Error(name, args)
	}
	if name, _ := pingCommand("darwin", 3, 2, "::1"); name != "ping6" {
		t.Error("macOS needs ping6 for IPv6")
	}
	if ok, _ := PingCheck(1)(context.Background(), "-f", second); ok {
		t.Error("an option passed as an address")
	}
}
