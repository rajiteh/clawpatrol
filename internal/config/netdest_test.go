package config

import (
	"net/netip"
	"reflect"
	"strings"
	"testing"
)

func TestParseNetDestination(t *testing.T) {
	pfx := netip.MustParsePrefix
	cases := []struct {
		in    string
		proto string
		host  string
		pfx   netip.Prefix
		ports []PortRange
	}{
		{in: "api.github.com:443", proto: "tcp", host: "api.github.com", ports: []PortRange{{443, 443}}},
		{in: "API.GitHub.com", proto: "tcp", host: "api.github.com"},
		{in: "*.pypi.org:443", proto: "tcp", host: "*.pypi.org", ports: []PortRange{{443, 443}}},
		{in: "udp://pool.ntp.org:123", proto: "udp", host: "pool.ntp.org", ports: []PortRange{{123, 123}}},
		{in: "TCP://x.example:80,443", proto: "tcp", host: "x.example", ports: []PortRange{{80, 80}, {443, 443}}},
		{in: "x.example:8000-9000,22", proto: "tcp", host: "x.example", ports: []PortRange{{8000, 9000}, {22, 22}}},
		{in: "10.20.0.0/16:5432", proto: "tcp", pfx: pfx("10.20.0.0/16"), ports: []PortRange{{5432, 5432}}},
		{in: "10.20.5.0/24", proto: "tcp", pfx: pfx("10.20.5.0/24")},
		{in: "192.0.2.7:22", proto: "tcp", pfx: pfx("192.0.2.7/32"), ports: []PortRange{{22, 22}}},
		{in: "2001:db8::/32", proto: "tcp", pfx: pfx("2001:db8::/32")},
		{in: "[2001:db8::/32]:443", proto: "tcp", pfx: pfx("2001:db8::/32"), ports: []PortRange{{443, 443}}},
		{in: "udp://[2001:db8::1]:53-54", proto: "udp", pfx: pfx("2001:db8::1/128"), ports: []PortRange{{53, 54}}},
		{in: "2001:db8::1", proto: "tcp", pfx: pfx("2001:db8::1/128")},
		{in: "::ffff:10.0.0.0/104", proto: "tcp", pfx: pfx("10.0.0.0/8")},
	}
	for _, tc := range cases {
		t.Run(tc.in, func(t *testing.T) {
			d, err := ParseNetDestination(tc.in)
			if err != nil {
				t.Fatalf("err = %v", err)
			}
			if d.Proto != tc.proto || d.Host != tc.host || d.Prefix != tc.pfx || !reflect.DeepEqual(d.Ports, tc.ports) {
				t.Fatalf("got %+v", d)
			}
		})
	}
}

func TestParseNetDestinationRejects(t *testing.T) {
	cases := map[string]string{
		"":                      "empty",
		"10.20.5":               "not a valid IP address or host name",
		"999.1.1.1:443":         "not a valid IP address or host name",
		"icmp://8.8.8.8":        "icmp is not relayed",
		"ICMP://example.com":    "icmp is not relayed",
		"sctp://x.example":      "unknown protocol",
		"10.0.0.1/8":            "host bits",
		"x.example:0":           "bad port",
		"x.example:70000":       "bad port",
		"x.example:9000-8000":   "backwards",
		"x.example:":            "trailing ':'",
		"x.example:http":        "bad port",
		"*.com":                 "TLD",
		"a.*.example":           "leftmost",
		"[2001:db8::/32]443":    "expected ':<ports>'",
		"[2001:db8::/32":        "missing ']'",
		"10.0.0.0/33":           "bad CIDR",
		"fe80::1%eth0":          "zone",
		"x.example:80,,443":     "bad port",
		"udp://":                "empty host",
		"host name.example:443": "bad host",
	}
	for in, want := range cases {
		t.Run(in, func(t *testing.T) {
			_, err := ParseNetDestination(in)
			if err == nil {
				t.Fatalf("accepted, want an error containing %q", want)
			}
			if !strings.Contains(err.Error(), want) {
				t.Fatalf("err = %v, want it to contain %q", err, want)
			}
		})
	}
}

func TestNetDestinationMatches(t *testing.T) {
	ip := netip.MustParseAddr
	mustParse := func(s string) NetDestination {
		d, err := ParseNetDestination(s)
		if err != nil {
			t.Fatalf("parse %q: %v", s, err)
		}
		return d
	}
	cases := []struct {
		entry string
		flow  NetFlow
		want  bool
	}{
		{"api.github.com:443", NetFlow{Proto: "tcp", IP: ip("140.82.1.1"), Port: 443, Hosts: []string{"api.github.com"}}, true},
		{"api.github.com:443", NetFlow{Proto: "tcp", IP: ip("140.82.1.1"), Port: 80, Hosts: []string{"api.github.com"}}, false},
		{"api.github.com:443", NetFlow{Proto: "udp", IP: ip("140.82.1.1"), Port: 443, Hosts: []string{"api.github.com"}}, false},
		{"api.github.com", NetFlow{Proto: "tcp", IP: ip("140.82.1.1"), Port: 22}, false},
		{"api.github.com", NetFlow{Proto: "tcp", IP: ip("140.82.1.1"), Port: 22, Hosts: []string{"other.example", "api.github.com"}}, true},
		{"*.pypi.org", NetFlow{Proto: "tcp", Port: 443, Hosts: []string{"files.pypi.org"}}, true},
		{"*.pypi.org", NetFlow{Proto: "tcp", Port: 443, Hosts: []string{"pypi.org"}}, false},
		{"10.20.0.0/16:5432", NetFlow{Proto: "tcp", IP: ip("10.20.9.9"), Port: 5432}, true},
		{"10.20.0.0/16:5432", NetFlow{Proto: "tcp", IP: ip("::ffff:10.20.9.9"), Port: 5432}, true},
		{"10.20.0.0/16:5432", NetFlow{Proto: "tcp", IP: ip("10.21.0.1"), Port: 5432}, false},
		{"10.20.0.0/16", NetFlow{Proto: "tcp", IP: ip("10.20.0.1"), Port: 1, Hosts: []string{"10.20.0.0"}}, true},
		{"[2001:db8::/32]:443", NetFlow{Proto: "tcp", IP: ip("2001:db8:1::5"), Port: 443}, true},
		{"x.example:8000-9000", NetFlow{Proto: "tcp", Port: 8500, Hosts: []string{"x.example"}}, true},
		{"x.example:8000-9000", NetFlow{Proto: "tcp", Port: 9001, Hosts: []string{"x.example"}}, false},
		{"udp://pool.ntp.org:123", NetFlow{Proto: "udp", Port: 123, Hosts: []string{"pool.ntp.org"}}, true},
	}
	for _, tc := range cases {
		if got := mustParse(tc.entry).Matches(tc.flow); got != tc.want {
			t.Errorf("%q.Matches(%+v) = %v, want %v", tc.entry, tc.flow, got, tc.want)
		}
	}
}
