package data

import (
	"math"
	"net"
	"slices"
	"testing"
)

func TestBundledLists(t *testing.T) {
	ips, err := IRResolvers()
	if err != nil || len(ips) != 7854 {
		t.Fatalf("%d resolvers, %v", len(ips), err)
	}
	cidrs, err := IRCIDRs()
	if err != nil || len(cidrs) != 1919 {
		t.Fatalf("%d ranges, %v", len(cidrs), err)
	}
	if n, err := TotalUsableIPs(cidrs); err != nil || n != 10815490 {
		t.Fatalf("%d IPs, %v", n, err)
	}
	sample, err := ExpandCIDRsSampled(cidrs, 10)
	if err != nil || len(sample) < 19000 {
		t.Fatalf("%d sampled, %v", len(sample), err)
	}
	slices.Sort(sample)
	if len(slices.Compact(sample)) != len(sample) {
		t.Error("the sample has duplicates")
	}
}

func TestCountUsable(t *testing.T) {
	for cidr, want := range map[string]int64{
		"1.1.1.1/32": 1, "1.1.1.0/31": 2, "1.1.1.0/30": 2, "1.1.1.0/24": 254,
		"0.0.0.0/1": 1<<31 - 2, "0.0.0.0/0": 1<<32 - 2, "::/64": 0,
	} {
		_, n, _ := net.ParseCIDR(cidr)
		if got := int64(countUsable(n)); got != min(want, math.MaxInt) {
			t.Errorf("%s: %d", cidr, got)
		}
	}
	// Must not wrap around on 32-bit systems.
	if n, _ := TotalUsableIPs([]string{"0.0.0.0/1", "128.0.0.0/1"}); n < 1<<30 {
		t.Errorf("total %d", n)
	}
	if _, err := TotalUsableIPs([]string{"nope"}); err == nil {
		t.Error("no error")
	}
}

func TestBatches(t *testing.T) {
	cidrs := []string{"1.0.0.0/30", "2.0.0.0/31", "::/64", "3.0.0.0/32", "4.0.0.0/29"}
	all, _ := ExpandCIDRsSampled(cidrs, 0)
	if len(all) != 11 {
		t.Fatal(all)
	}
	for _, size := range []int{1, 2, 3, 10, 11, 12, math.MaxInt} {
		var got []string
		for off := 0; off < len(all); off = len(got) {
			batch, total, err := ExpandCIDRsBatch(cidrs, off, size)
			if err != nil || total != 11 || len(batch) == 0 {
				t.Fatalf("size %d offset %d: %v %d %v", size, off, batch, total, err)
			}
			got = append(got, batch...)
		}
		if !slices.Equal(got, all) {
			t.Errorf("size %d: %v", size, got)
		}
	}
	if b, _, _ := ExpandCIDRsBatch(cidrs, 99, 5); len(b) != 0 {
		t.Error(b)
	}
}
