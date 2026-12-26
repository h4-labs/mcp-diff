package diff

import (
	"fmt"
	"net/netip"
	"net/url"
	"strconv"
	"strings"
)

var (
	prefixCGNAT      = netip.MustParsePrefix("100.64.0.0/10")
	prefixSiteLocal6 = netip.MustParsePrefix("fec0::/10")
	prefixNAT64Well  = netip.MustParsePrefix("64:ff9b::/96")
	prefixNAT64Local = netip.MustParsePrefix("64:ff9b:1::/48")
	prefixV4Compat6  = netip.MustParsePrefix("::/96")
	prefixV4Trans6   = netip.MustParsePrefix("::ffff:0:0:0/96")
	prefix6to4       = netip.MustParsePrefix("2002::/16")
	prefixTeredo     = netip.MustParsePrefix("2001::/32")
	addrAWSIMDSv4    = netip.MustParseAddr("169.254.169.254")
	addrAWSECSMeta   = netip.MustParseAddr("169.254.170.2")
	addrAWSIMDSv6    = netip.MustParseAddr("fd00:ec2::254")
)

func isNonPublicOrReserved(ip netip.Addr) bool {
	if !ip.IsValid() {
		return true
	}
	if ip.IsLoopback() || ip.IsPrivate() || ip.IsLinkLocalUnicast() ||
		ip.IsLinkLocalMulticast() || ip.IsMulticast() || ip.IsUnspecified() {
		return true
	}
	return prefixCGNAT.Contains(ip) || prefixSiteLocal6.Contains(ip) ||
		prefixNAT64Well.Contains(ip) || prefixNAT64Local.Contains(ip) ||
		prefixV4Compat6.Contains(ip) || prefixV4Trans6.Contains(ip) ||
		prefix6to4.Contains(ip) || prefixTeredo.Contains(ip)
}

func isMetadataIP(ip netip.Addr) bool {
	return ip == addrAWSIMDSv4 || ip == addrAWSECSMeta || ip == addrAWSIMDSv6 ||
		ip.IsLinkLocalUnicast() || ip.IsLinkLocalMulticast()
}

// classifyURLRisk inspects an MCP endpoint URL for dangerous schemes, cloud IMDS
// targets, alternate-encoded non-public IPs, and (when isRegistry is true) loopback
// or private-network hosts. Canonical localhost/127.0.0.1/::1 and RFC1918 LAN IPs
// are permitted for local client configs to avoid false positives on dev servers.
func classifyURLRisk(rawURL string, isRegistry bool) (reason, severity string, risky bool) {
	trimmed := strings.TrimSpace(rawURL)
	if trimmed == "" {
		return "", "", false
	}
	u, err := url.Parse(trimmed)
	if err != nil {
		return "", "", false
	}
	scheme := strings.ToLower(u.Scheme)
	switch scheme {
	case "file", "gopher", "dict", "ftp", "ldap", "ldaps", "php", "jar", "netdoc", "expect":
		return fmt.Sprintf("dangerous URL scheme %q in MCP endpoint", scheme), "CRITICAL", true
	case "http", "https", "ws", "wss":
	default:
		return "", "", false
	}

	host := strings.ToLower(strings.TrimSuffix(u.Hostname(), "."))
	if host == "" {
		return "", "", false
	}
	if host == "metadata.google.internal" || host == "metadata.goog" ||
		host == "metadata.azure.internal" || host == "instance-data" {
		return fmt.Sprintf("cloud metadata host %q in MCP endpoint", host), "CRITICAL", true
	}

	if ip, ok := parseAnyIP(host); ok {
		unmapped := ip.WithZone("").Unmap()
		if isMetadataIP(unmapped) {
			return fmt.Sprintf("cloud metadata or link-local IP %s (%q) in MCP endpoint", unmapped.String(), host), "CRITICAL", true
		}
		if unmapped.IsUnspecified() {
			return fmt.Sprintf("unspecified IP %s (%q) in MCP endpoint", unmapped.String(), host), "HIGH", true
		}
		if isNonPublicOrReserved(unmapped) {
			if host != unmapped.String() {
				return fmt.Sprintf("alternate-encoded non-public IP %s (%q) in MCP endpoint", unmapped.String(), host), "HIGH", true
			}
			if isRegistry {
				return fmt.Sprintf("non-public or internal IP %s in registry MCP endpoint", unmapped.String()), "HIGH", true
			}
		}
		return "", "", false
	}

	if isRegistry && (host == "localhost" || strings.HasSuffix(host, ".localhost")) {
		return fmt.Sprintf("loopback host %q in registry MCP endpoint", host), "HIGH", true
	}
	return "", "", false
}

// parseAnyIP parses standard IPv4/IPv6 as well as single-integer (decimal/hex/octal)
// and 2/3/4-part inet_aton shorthand or alternate-base IPv4 literals.
func parseAnyIP(host string) (netip.Addr, bool) {
	if ip, err := netip.ParseAddr(host); err == nil {
		return ip, true
	}
	parts := strings.Split(host, ".")
	if len(parts) < 1 || len(parts) > 4 {
		return netip.Addr{}, false
	}
	vals := make([]uint64, len(parts))
	for i, p := range parts {
		if p == "" {
			return netip.Addr{}, false
		}
		v, err := strconv.ParseUint(p, 0, 32)
		if err != nil {
			return netip.Addr{}, false
		}
		vals[i] = v
	}
	var ip uint32
	switch len(vals) {
	case 1:
		ip = uint32(vals[0])
	case 2:
		if vals[0] > 0xff || vals[1] > 0xffffff {
			return netip.Addr{}, false
		}
		ip = uint32(vals[0]<<24 | vals[1])
	case 3:
		if vals[0] > 0xff || vals[1] > 0xff || vals[2] > 0xffff {
			return netip.Addr{}, false
		}
		ip = uint32(vals[0]<<24 | vals[1]<<16 | vals[2])
	case 4:
		for _, v := range vals {
			if v > 0xff {
				return netip.Addr{}, false
			}
		}
		ip = uint32(vals[0]<<24 | vals[1]<<16 | vals[2]<<8 | vals[3])
	}
	return netip.AddrFrom4([4]byte{byte(ip >> 24), byte(ip >> 16), byte(ip >> 8), byte(ip)}), true
}
