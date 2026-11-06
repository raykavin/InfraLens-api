package notification

import "net/netip"

// special lists ranges that are not public although netip reports them as
// global unicast: shared, reserved, documentation and translation ranges
// (NAT64 and 6to4 can carry a private IPv4 address).
var special = []netip.Prefix{
	netip.MustParsePrefix("0.0.0.0/8"),
	netip.MustParsePrefix("100.64.0.0/10"), // shared address space (CGNAT)
	netip.MustParsePrefix("192.0.0.0/24"),  // IETF protocol assignments
	netip.MustParsePrefix("192.0.2.0/24"),  // documentation
	netip.MustParsePrefix("198.18.0.0/15"), // benchmarking
	netip.MustParsePrefix("198.51.100.0/24"),
	netip.MustParsePrefix("203.0.113.0/24"),
	netip.MustParsePrefix("240.0.0.0/4"), // reserved
	netip.MustParsePrefix("64:ff9b::/96"),
	netip.MustParsePrefix("64:ff9b:1::/48"),
	netip.MustParsePrefix("100::/64"),      // discard
	netip.MustParsePrefix("2001::/23"),     // IETF protocol assignments (Teredo, ...)
	netip.MustParsePrefix("2001:db8::/32"), // documentation
	netip.MustParsePrefix("2002::/16"),     // 6to4
}

// Public reports whether addr is a public unicast address: not loopback,
// private, link-local (cloud metadata services), multicast, unspecified or
// a special-purpose range.
func Public(addr netip.Addr) bool {
	addr = addr.Unmap()
	if !addr.IsGlobalUnicast() || addr.IsPrivate() {
		return false
	}
	for _, p := range special {
		if p.Contains(addr) {
			return false
		}
	}
	return true
}

// Policy decides which addresses outgoing notifications may reach: public
// ones always, non-public ones only inside networks the operator allowed
// explicitly (configuration file, never the UI).
type Policy struct {
	Allowed []netip.Prefix
}

// Allows reports whether a connection may reach addr.
func (p Policy) Allows(addr netip.Addr) bool {
	addr = addr.Unmap()
	if Public(addr) {
		return true
	}
	for _, n := range p.Allowed {
		if n.Contains(addr) {
			return true
		}
	}
	return false
}
