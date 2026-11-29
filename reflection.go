package main

import "net/netip"

// Additional non-public source ranges encountered with shared NAT, synthetic
// DNS, benchmarking and documentation, beyond the standard IP predicates.
// IANA IPv4/IPv6 Special-Purpose Address Registries (2026-11-29 snapshot).
var nonPublicReflection = []netip.Prefix{
	netip.MustParsePrefix("100.64.0.0/10"), netip.MustParsePrefix("0.0.0.0/8"), netip.MustParsePrefix("240.0.0.0/4"),
	netip.MustParsePrefix("192.0.2.0/24"), netip.MustParsePrefix("198.51.100.0/24"), netip.MustParsePrefix("203.0.113.0/24"), netip.MustParsePrefix("198.18.0.0/15"),
	netip.MustParsePrefix("2001:db8::/32"), netip.MustParsePrefix("3fff::/20"), netip.MustParsePrefix("2001:2::/48"), netip.MustParsePrefix("100::/64"), netip.MustParsePrefix("100:0:0:1::/64"),
}

func publicReflection(ip netip.Addr) bool {
	if !ip.IsGlobalUnicast() || ip.IsPrivate() {
		return false
	}
	for _, prefix := range nonPublicReflection {
		if prefix.Contains(ip) {
			return false
		}
	}
	return true
}
