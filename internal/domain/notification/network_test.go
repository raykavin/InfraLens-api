package notification

import (
	"net/netip"
	"testing"
)

func TestPublic(t *testing.T) {
	for addr, want := range map[string]bool{
		"8.8.8.8":              true,
		"2001:4860:4860::8888": true,
		"10.1.2.3":             false,
		"172.16.0.1":           false,
		"192.168.1.1":          false,
		"127.0.0.1":            false,
		"169.254.169.254":      false, // cloud metadata
		"100.64.1.1":           false,
		"0.1.2.3":              false,
		"0.0.0.0":              false,
		"255.255.255.255":      false,
		"224.0.0.1":            false,
		"::1":                  false,
		"::":                   false,
		"fc00::1":              false,
		"fe80::1":              false,
		"::ffff:10.0.0.1":      false, // IPv4-mapped private
		"::ffff:8.8.8.8":       true,
		"64:ff9b::a00:1":       false, // NAT64 of 10.0.0.1
		"2002:a00:1::1":        false, // 6to4 of 10.0.0.1
	} {
		if got := Public(netip.MustParseAddr(addr)); got != want {
			t.Errorf("Public(%s) = %v, want %v", addr, got, want)
		}
	}
}

func TestPolicy_AllowsOnlyListedPrivateNetworks(t *testing.T) {
	p := Policy{Allowed: []netip.Prefix{netip.MustParsePrefix("10.20.0.0/16")}}
	for addr, want := range map[string]bool{
		"10.20.3.4":        true,
		"::ffff:10.20.3.4": true,
		"10.21.0.1":        false,
		"127.0.0.1":        false,
		"1.1.1.1":          true,
	} {
		if got := p.Allows(netip.MustParseAddr(addr)); got != want {
			t.Errorf("Allows(%s) = %v, want %v", addr, got, want)
		}
	}
	if (Policy{}).Allows(netip.MustParseAddr("192.168.0.10")) {
		t.Error("an empty policy must refuse private addresses")
	}
}
