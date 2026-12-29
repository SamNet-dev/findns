package scanner

import (
	"bytes"
	"context"
	"fmt"
	"io"
	"net/http"
	"time"

	"github.com/miekg/dns"
)

// WellKnownDoH are public DoH endpoints that are built into findns.
var WellKnownDoH = []string{
	"https://dns.google/dns-query",
	"https://cloudflare-dns.com/dns-query",
	"https://dns.quad9.net/dns-query",
	"https://doh.opendns.com/dns-query",
	"https://dns.nextdns.io/dns-query",
	"https://doh.cleanbrowsing.org/doh/security-filter/",
	"https://dns.adguard-dns.com/dns-query",
	"https://dns.mullvad.net/dns-query",
	"https://dns.switch.ch/dns-query",
	"https://dns.digitale-gesellschaft.ch/dns-query",
	"https://doh.libredns.gr/dns-query",
	"https://dns.aa.net.uk/dns-query",
	"https://odvr.nic.cz/dns-query",
	"https://doh.applied-privacy.net/query",
	"https://dns.twnic.tw/dns-query",
	"https://doh-de.blahdns.com/dns-query",
	"https://doh.ffmuc.net/dns-query",
	"https://dns.njal.la/dns-query",
}

// Some servers (Quad9 for one) only accept HTTP/2, which Go turns off for a
// custom transport unless it is asked for.
var dohHTTPClient = &http.Client{
	Transport: &http.Transport{
		ForceAttemptHTTP2:   true,
		MaxIdleConnsPerHost: 10,
		IdleConnTimeout:     30 * time.Second,
		TLSHandshakeTimeout: 10 * time.Second,
	},
}

func exchangeDoH(ctx context.Context, url string, m *dns.Msg, timeout time.Duration) (*dns.Msg, time.Duration, error) {
	packed, err := m.Pack()
	if err != nil {
		return nil, 0, err
	}
	ctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()

	req, err := http.NewRequestWithContext(ctx, http.MethodPost, url, bytes.NewReader(packed))
	if err != nil {
		return nil, 0, err
	}
	req.Header.Set("Content-Type", "application/dns-message")
	req.Header.Set("Accept", "application/dns-message")

	start := time.Now()
	resp, err := dohHTTPClient.Do(req)
	if err != nil {
		return nil, 0, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, 0, fmt.Errorf("HTTP %d", resp.StatusCode)
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, dns.MaxMsgSize))
	if err != nil {
		return nil, 0, err
	}
	rtt := time.Since(start)

	r := new(dns.Msg)
	if err := r.Unpack(body); err != nil {
		return nil, 0, err
	}
	// RFC 8484 lets a server set the ID to 0.
	if r.Id == 0 {
		r.Id = m.Id
	}
	if !isReplyTo(r, m) {
		return nil, 0, errBadReply
	}
	return r, rtt, nil
}

// DoHResolveCheck tests whether a DoH resolver returns an address for domain.
func DoHResolveCheck(domain string, count int) CheckFunc {
	return func(ctx context.Context, url string, timeout time.Duration) (bool, Metrics) {
		return repeatLatency(ctx, count, func() (time.Duration, bool) {
			r, rtt, err := exchangeDoH(ctx, url, newQuery(domain, dns.TypeA, 0), timeout)
			return rtt, err == nil && r.Rcode == dns.RcodeSuccess && len(r.Answer) > 0
		})
	}
}

// DoHTunnelCheck is TunnelCheck for DoH resolvers.
func DoHTunnelCheck(domain string, count int) CheckFunc {
	return func(ctx context.Context, url string, timeout time.Duration) (bool, Metrics) {
		return repeatLatency(ctx, count, func() (time.Duration, bool) {
			m := newQuery("tun-"+randLabel(8)+"."+domain, dns.TypeTXT, 0)
			r, rtt, err := exchangeDoH(ctx, url, m, timeout)
			return rtt, err == nil && reachedTunnelServer(r, domain)
		})
	}
}
