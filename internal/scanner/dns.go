package scanner

import (
	"context"
	"errors"
	"math/rand"
	"net"
	"strings"
	"time"

	"github.com/miekg/dns"
)

// dnsPort is a variable so that tests can use an unprivileged port.
var dnsPort = "53"

var errBadReply = errors.New("reply does not match the query")

func randLabel(n int) string {
	const chars = "abcdefghijklmnopqrstuvwxyz0123456789"
	b := make([]byte, n)
	for i := range b {
		b[i] = chars[rand.Intn(len(chars))]
	}
	return string(b)
}

// newQuery builds a recursive query. ednsSize 0 leaves the EDNS0 record out.
func newQuery(name string, qtype uint16, ednsSize int) *dns.Msg {
	m := new(dns.Msg)
	m.SetQuestion(dns.Fqdn(name), qtype)
	if ednsSize > 0 {
		m.SetEdns0(uint16(min(ednsSize, dns.MaxMsgSize)), false)
	}
	return m
}

// exchangeUDP sends one query over UDP and returns the reply with its latency.
// There is no fallback to TCP: the tunnel clients speak UDP, so a resolver that
// only answers over TCP is of no use to them.
func exchangeUDP(ctx context.Context, resolver string, m *dns.Msg, timeout time.Duration) (*dns.Msg, time.Duration, error) {
	ctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()

	c := &dns.Client{Net: "udp", Timeout: timeout}
	conn, err := c.DialContext(ctx, net.JoinHostPort(resolver, dnsPort))
	if err != nil {
		return nil, 0, err
	}
	defer conn.Close()
	// The dns package does not watch ctx while it reads. Closing the socket does.
	defer context.AfterFunc(ctx, func() { conn.Close() })()

	r, rtt, err := c.ExchangeWithConnContext(ctx, m, conn)
	if err != nil {
		return nil, 0, err
	}
	if !isReplyTo(r, m) {
		return nil, 0, errBadReply
	}
	return r, rtt, nil
}

// isReplyTo rejects echoed queries and replies to another question. Some servers
// leave the question out of an error reply.
func isReplyTo(r, m *dns.Msg) bool {
	if r == nil || !r.Response || r.Id != m.Id {
		return false
	}
	if len(r.Question) == 0 {
		return r.Rcode != dns.RcodeSuccess
	}
	q, a := m.Question[0], r.Question[0]
	return q.Qtype == a.Qtype && strings.EqualFold(q.Name, a.Name)
}

// ednsRejected reports whether the server refused the query because of EDNS0.
func ednsRejected(r *dns.Msg) bool {
	return r.Rcode == dns.RcodeFormatError || r.Rcode == dns.RcodeNotImplemented || r.Rcode == dns.RcodeBadVers
}

// reachedTunnelServer reports whether a reply to a random name below domain can
// have come from the tunnel server.
//
// Tunnel servers answer such a probe with NXDOMAIN (dnstt), an empty NOERROR or
// a TXT record, and never add an SOA record. If the domain is not delegated, the
// answer comes from the parent zone, and then it carries the SOA of that zone.
func reachedTunnelServer(r *dns.Msg, domain string) bool {
	if r.Rcode != dns.RcodeSuccess && r.Rcode != dns.RcodeNameError {
		return false
	}
	for _, rr := range r.Answer {
		switch rr.(type) {
		case *dns.TXT, *dns.CNAME:
			return true
		}
	}
	if len(r.Answer) > 0 {
		return false // for example a forged A record as the answer to a TXT query
	}
	domain = dns.CanonicalName(domain)
	for _, rr := range r.Ns {
		owner := dns.CanonicalName(rr.Header().Name)
		switch rr.(type) {
		case *dns.SOA:
			if owner != domain && dns.IsSubDomain(owner, domain) {
				return false
			}
		case *dns.NS:
			// A referral: this server does not resolve for us.
			if dns.IsSubDomain(owner, domain) {
				return false
			}
		}
	}
	return true
}
