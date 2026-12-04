package config

import (
	"fmt"
	"net/netip"
	"strconv"
	"strings"

	"github.com/denoland/clawpatrol/internal/config/hostmatch"
)

// NetFamily is the endpoint and rule family of `endpoint "net"`.
const NetFamily = "net"

// Flow protocols a `net` destination entry can name.
const (
	NetProtoTCP = "tcp"
	NetProtoUDP = "udp"
)

// PortRange is an inclusive port range. A single port has Lo == Hi.
type PortRange struct {
	Lo, Hi uint16
}

// NetDestination is one parsed entry of a `net` rule's `destinations`
// list:
//
//	[proto://]<host | *.suffix | cidr>[:<ports>]
//
// Exactly one of Host and Prefix is set. A bare IP literal parses as a
// single-address prefix. An empty Ports matches every port.
type NetDestination struct {
	Raw    string
	Proto  string
	Host   string
	Prefix netip.Prefix
	Ports  []PortRange
}

// ParseNetDestination parses one `destinations` entry.
func ParseNetDestination(raw string) (NetDestination, error) {
	d := NetDestination{Raw: raw, Proto: NetProtoTCP}
	s := strings.TrimSpace(raw)
	if s == "" {
		return d, fmt.Errorf("empty entry")
	}
	if i := strings.Index(s, "://"); i >= 0 {
		switch proto := strings.ToLower(s[:i]); proto {
		case NetProtoTCP, NetProtoUDP:
			d.Proto = proto
		case "icmp":
			return d, fmt.Errorf("icmp is not relayed")
		default:
			return d, fmt.Errorf("unknown protocol %q (want tcp or udp)", proto)
		}
		s = s[i+3:]
	}
	target, ports, err := splitNetTarget(s)
	if err != nil {
		return d, err
	}
	if ports != "" {
		if d.Ports, err = parsePortList(ports); err != nil {
			return d, err
		}
	}
	switch {
	case strings.Contains(target, "/"):
		p, err := netip.ParsePrefix(target)
		if err != nil {
			return d, fmt.Errorf("bad CIDR %q: %v", target, err)
		}
		if p.Masked() != p {
			return d, fmt.Errorf("CIDR %q has host bits set; write it as %s", target, p.Masked())
		}
		d.Prefix = netip.PrefixFrom(p.Addr().Unmap(), unmappedBits(p))
	default:
		if ip, err := netip.ParseAddr(target); err == nil {
			if ip.Zone() != "" {
				return d, fmt.Errorf("address %q must not carry a zone", target)
			}
			ip = ip.Unmap()
			d.Prefix = netip.PrefixFrom(ip, ip.BitLen())
			break
		}
		if err := hostmatch.ValidateHost(target); err != nil {
			return d, err
		}
		if allDigitLabels(target) {
			return d, fmt.Errorf("%q is not a valid IP address or host name", target)
		}
		if strings.ContainsAny(target, ":[]/ ") {
			return d, fmt.Errorf("bad host %q", target)
		}
		d.Host = strings.ToLower(strings.TrimSuffix(target, "."))
	}
	return d, nil
}

// unmappedBits keeps an IPv4-mapped IPv6 prefix comparable with the
// unmapped IPv4 addresses flows carry.
func unmappedBits(p netip.Prefix) int {
	if p.Addr().Is4In6() && p.Bits() >= 96 {
		return p.Bits() - 96
	}
	return p.Bits()
}

// splitNetTarget splits "target[:ports]". A bracketed target is an
// IPv6 address or prefix; an unbracketed one with several colons is an
// IPv6 address or prefix with no port.
func splitNetTarget(s string) (target, ports string, err error) {
	if strings.HasPrefix(s, "[") {
		end := strings.IndexByte(s, ']')
		if end < 0 {
			return "", "", fmt.Errorf("missing ']' in %q", s)
		}
		target, rest := s[1:end], s[end+1:]
		if rest == "" {
			return target, "", nil
		}
		if !strings.HasPrefix(rest, ":") || len(rest) == 1 {
			return "", "", fmt.Errorf("expected ':<ports>' after ']' in %q", s)
		}
		return target, rest[1:], nil
	}
	if strings.Count(s, ":") > 1 {
		return s, "", nil
	}
	if i := strings.LastIndexByte(s, ':'); i >= 0 {
		if i == len(s)-1 {
			return "", "", fmt.Errorf("trailing ':' with no port in %q", s)
		}
		return s[:i], s[i+1:], nil
	}
	return s, "", nil
}

func parsePortList(s string) ([]PortRange, error) {
	var out []PortRange
	for _, part := range strings.Split(s, ",") {
		part = strings.TrimSpace(part)
		lo, hi, isRange := strings.Cut(part, "-")
		a, err := parsePort(lo)
		if err != nil {
			return nil, err
		}
		b := a
		if isRange {
			if b, err = parsePort(hi); err != nil {
				return nil, err
			}
			if b < a {
				return nil, fmt.Errorf("port range %q runs backwards", part)
			}
		}
		out = append(out, PortRange{Lo: a, Hi: b})
	}
	return out, nil
}

func parsePort(s string) (uint16, error) {
	n, err := strconv.ParseUint(strings.TrimSpace(s), 10, 16)
	if err != nil || n == 0 {
		return 0, fmt.Errorf("bad port %q (want 1-65535)", s)
	}
	return uint16(n), nil
}

// NetFlow is what a `net` rule is matched against: one relayed flow.
type NetFlow struct {
	Proto string
	IP    netip.Addr
	Port  uint16
	// Host is the label used for the flow: the SNI on a TLS splice,
	// else the most recent DNS name of IP. Empty if none.
	Host string
	// Hosts are every name host entries match against.
	Hosts []string
}

// Matches reports whether the flow matches the entry.
func (d NetDestination) Matches(f NetFlow) bool {
	if d.Proto != f.Proto {
		return false
	}
	if len(d.Ports) > 0 {
		in := false
		for _, r := range d.Ports {
			if f.Port >= r.Lo && f.Port <= r.Hi {
				in = true
				break
			}
		}
		if !in {
			return false
		}
	}
	if d.Prefix.IsValid() {
		return f.IP.IsValid() && d.Prefix.Contains(f.IP.Unmap())
	}
	wildcard := strings.HasPrefix(d.Host, "*.")
	for _, h := range f.Hosts {
		if wildcard && hostmatch.MatchWildcard(d.Host, h) || !wildcard && d.Host == h {
			return true
		}
	}
	return false
}

// allDigitLabels reports whether every label of host is numeric, as in
// a mistyped IPv4 address ("10.20.5", "999.1.1.1").
func allDigitLabels(host string) bool {
	for _, l := range strings.Split(strings.TrimSuffix(host, "."), ".") {
		if l == "" || strings.Trim(l, "0123456789") != "" {
			return false
		}
	}
	return true
}
