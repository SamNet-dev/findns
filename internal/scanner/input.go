package scanner

import (
	"bufio"
	"bytes"
	"encoding/json"
	"fmt"
	"net"
	"os"
	"strings"
	"unicode/utf16"
)

// maxCIDRTotal limits what the ranges of one input file may expand to. The whole
// Iranian address space (10.8M) fits.
const maxCIDRTotal = 1 << 24

// Input is the content of a resolver list.
type Input struct {
	Entries []string // IP addresses and DoH URLs, without duplicates
	Notes   []string // what the user should know about skipped or changed lines
}

func (in *Input) note(count int, format string) {
	if count > 0 {
		in.Notes = append(in.Notes, fmt.Sprintf(format, count))
	}
}

// Only keeps the entries that fit the scan mode: DoH URLs or IP addresses.
func (in *Input) Only(doh bool) {
	kept := make([]string, 0, len(in.Entries))
	for _, e := range in.Entries {
		if isURL(e) == doh {
			kept = append(kept, e)
		}
	}
	skipped := len(in.Entries) - len(kept)
	in.Entries = kept
	if doh {
		in.note(skipped, "skipped %d IP addresses: DoH mode needs URLs like https://dns.google/dns-query")
	} else {
		in.note(skipped, "skipped %d DoH URLs: they need DoH mode (--doh)")
	}
}

func isURL(s string) bool { return strings.HasPrefix(s, "https://") }

// LoadInput reads a text file (IPs, CIDR ranges and DoH URLs) or a JSON report.
func LoadInput(path string, includeFailed bool) (Input, error) {
	raw, err := ReadText(path)
	if err != nil {
		return Input{}, err
	}
	if strings.HasSuffix(strings.ToLower(path), ".json") {
		return parseJSON(raw, includeFailed)
	}
	return parseText(raw)
}

// ReadText reads a text file in UTF-8 or UTF-16.
func ReadText(path string) ([]byte, error) {
	raw, err := os.ReadFile(path)
	return toUTF8(raw), err
}

// toUTF8 removes a byte order mark and decodes UTF-16, which is what ">" writes
// in Windows PowerShell.
func toUTF8(raw []byte) []byte {
	if rest, ok := bytes.CutPrefix(raw, []byte{0xEF, 0xBB, 0xBF}); ok {
		return rest
	}
	if len(raw) < 2 {
		return raw
	}
	little := raw[0] == 0xFF && raw[1] == 0xFE
	big := raw[0] == 0xFE && raw[1] == 0xFF
	if !little && !big {
		return raw
	}
	units := make([]uint16, 0, len(raw)/2)
	for i := 2; i+1 < len(raw); i += 2 {
		if little {
			units = append(units, uint16(raw[i])|uint16(raw[i+1])<<8)
		} else {
			units = append(units, uint16(raw[i])<<8|uint16(raw[i+1]))
		}
	}
	return []byte(string(utf16.Decode(units)))
}

// item is one usable line of the input: an entry or a range.
type item struct {
	entry string
	ipNet *net.IPNet
}

// collector gathers entries without duplicates. It expands the ranges at the
// end, when it is known that they are not too large together.
type collector struct {
	Input
	items                 []item
	seen                  map[string]struct{}
	dupes, invalid, ports int
	ranges, fromRanges    int
}

func (c *collector) add(entry string) {
	if _, ok := c.seen[entry]; ok {
		c.dupes++
		return
	}
	c.seen[entry] = struct{}{}
	c.Entries = append(c.Entries, entry)
}

// parse adds one field: a DoH URL, a CIDR range or an IP with an optional port.
func (c *collector) parse(field string) error {
	if isURL(field) {
		c.items = append(c.items, item{entry: field})
		return nil
	}
	if strings.Contains(field, "/") {
		_, ipNet, err := net.ParseCIDR(field)
		if err != nil {
			c.invalid++
			return nil
		}
		ones, bits := ipNet.Mask.Size()
		if bits-ones > 24 || c.fromRanges+1<<(bits-ones) > maxCIDRTotal {
			return fmt.Errorf("the ranges expand to more than %d IPs (at %s); use smaller ranges", maxCIDRTotal, field)
		}
		c.ranges++
		c.fromRanges += 1 << (bits - ones)
		c.items = append(c.items, item{ipNet: ipNet})
		return nil
	}
	host := strings.TrimSuffix(strings.TrimPrefix(field, "["), "]")
	if h, port, err := net.SplitHostPort(field); err == nil {
		host = h
		if port != "53" {
			c.ports++
		}
	}
	ip := net.ParseIP(host)
	if ip == nil {
		c.invalid++
		return nil
	}
	c.items = append(c.items, item{entry: ip.String()})
	return nil
}

func (c *collector) finish() Input {
	c.seen = make(map[string]struct{}, len(c.items)+c.fromRanges)
	for _, it := range c.items {
		if it.ipNet == nil {
			c.add(it.entry)
			continue
		}
		for _, ip := range expandCIDR(it.ipNet) {
			c.add(ip)
		}
	}
	if c.ranges > 0 {
		c.Notes = append(c.Notes, fmt.Sprintf("expanded %d CIDR ranges to %d IPs in total", c.ranges, len(c.Entries)))
	}
	c.note(c.invalid, "skipped %d invalid entries")
	c.note(c.dupes, "removed %d duplicate entries")
	c.note(c.ports, "ignored the port of %d entries: findns always uses port 53")
	if n := len(c.Entries); n > 100000 {
		c.note(n, "%d IPs is a lot; this scan will take long")
	}
	return c.Input
}

func parseText(raw []byte) (Input, error) {
	var c collector
	sc := bufio.NewScanner(bytes.NewReader(raw))
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if strings.HasPrefix(line, "#") {
			continue
		}
		// The entry is the first field. A name or a comment may follow it.
		fields := strings.FieldsFunc(line, func(r rune) bool { return strings.ContainsRune(" \t,;", r) })
		if len(fields) == 0 {
			continue
		}
		field := fields[0]
		if !isURL(field) {
			field, _, _ = strings.Cut(field, "#")
		}
		if err := c.parse(field); err != nil {
			return Input{}, err
		}
	}
	if err := sc.Err(); err != nil {
		return Input{}, err
	}
	return c.finish(), nil
}

func parseJSON(raw []byte, includeFailed bool) (Input, error) {
	var report ChainReport
	if err := json.Unmarshal(raw, &report); err != nil {
		return Input{}, err
	}
	records := report.Passed
	if includeFailed {
		records = append(append(records, report.Partial...), report.Failed...)
	}
	var c collector
	for _, rec := range records {
		if strings.Contains(rec.IP, "/") && !isURL(rec.IP) {
			c.invalid++
			continue
		}
		if err := c.parse(rec.IP); err != nil {
			return Input{}, err
		}
	}
	return c.finish(), nil
}

// expandCIDR lists the addresses of a range. For IPv4 it leaves out the network
// and broadcast addresses, except in /31 and /32.
func expandCIDR(ipNet *net.IPNet) []string {
	ones, bits := ipNet.Mask.Size()
	n := 1 << (bits - ones)
	ips := make([]string, 0, n)
	ip := bytes.Clone(ipNet.IP)
	for range n {
		ips = append(ips, net.IP(ip).String())
		for j := len(ip) - 1; j >= 0; j-- {
			ip[j]++
			if ip[j] > 0 {
				break
			}
		}
	}
	if bits == 32 && n > 2 {
		return ips[1 : n-1]
	}
	return ips
}
