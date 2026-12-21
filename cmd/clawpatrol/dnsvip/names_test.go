package dnsvip

import (
	"context"
	"net"
	"net/netip"
	"reflect"
	"testing"
	"time"

	"github.com/miekg/dns"
)

type fakeClock struct{ t time.Time }

func (c *fakeClock) now() time.Time { return c.t }

func newTestNameCache(maxIPs, maxNames int, extra time.Duration) (*NameCache, *fakeClock) {
	clk := &fakeClock{t: time.Unix(1_700_000_000, 0)}
	c := NewNameCache(maxIPs, maxNames, extra)
	c.now = clk.now
	return c, clk
}

func addr(s string) netip.Addr { return netip.MustParseAddr(s) }

func TestNameCacheRecordNormalizes(t *testing.T) {
	c, _ := newTestNameCache(0, 0, 0)
	c.Record("API.GitHub.com.", []netip.Addr{addr("192.0.2.1"), addr("2001:db8::1")}, 30)
	for _, ip := range []string{"192.0.2.1", "2001:db8::1", "::ffff:192.0.2.1"} {
		if got := c.Names(addr(ip)); !reflect.DeepEqual(got, []string{"api.github.com"}) {
			t.Errorf("Names(%s) = %v, want [api.github.com]", ip, got)
		}
	}
	if got := c.Names(addr("192.0.2.2")); got != nil {
		t.Errorf("Names(unrecorded) = %v, want nil", got)
	}
}

func TestNameCacheNewestFirst(t *testing.T) {
	c, clk := newTestNameCache(0, 0, 0)
	ip := addr("192.0.2.1")
	c.Record("a.example", []netip.Addr{ip}, 30)
	clk.t = clk.t.Add(time.Second)
	c.Record("b.example", []netip.Addr{ip}, 30)
	clk.t = clk.t.Add(time.Second)
	c.Record("a.example", []netip.Addr{ip}, 30)
	if got, want := c.Names(ip), []string{"a.example", "b.example"}; !reflect.DeepEqual(got, want) {
		t.Fatalf("Names = %v, want %v", got, want)
	}
}

func TestNameCacheExpiry(t *testing.T) {
	c, clk := newTestNameCache(0, 0, 10*time.Minute)
	ip := addr("192.0.2.1")
	c.Record("a.example", []netip.Addr{ip}, 30)
	clk.t = clk.t.Add(10*time.Minute + 29*time.Second)
	if got := c.Names(ip); len(got) != 1 {
		t.Fatalf("before ttl+extra: Names = %v, want one name", got)
	}
	clk.t = clk.t.Add(time.Second)
	if got := c.Names(ip); got != nil {
		t.Fatalf("at ttl+extra: Names = %v, want nil", got)
	}
	// The expired entry stays until a sweep removes it.
	if c.Len() != 1 {
		t.Fatalf("Len before sweep = %d, want 1", c.Len())
	}
	c.Sweep()
	if c.Len() != 0 {
		t.Fatalf("Len after sweep = %d, want 0", c.Len())
	}
}

func TestNameCacheSetExtraTTL(t *testing.T) {
	c, clk := newTestNameCache(0, 0, 10*time.Minute)
	c.SetExtraTTL(0)
	ip := addr("192.0.2.1")
	c.Record("a.example", []netip.Addr{ip}, 30)
	clk.t = clk.t.Add(30 * time.Second)
	if got := c.Names(ip); got != nil {
		t.Fatalf("extra 0: Names after answer TTL = %v, want nil", got)
	}
}

func TestNameCacheRecordSweepsPeriodically(t *testing.T) {
	c, clk := newTestNameCache(0, 0, 0)
	c.Record("old.example", []netip.Addr{addr("192.0.2.1")}, 1)
	clk.t = clk.t.Add(nameSweepInterval)
	c.Record("new.example", []netip.Addr{addr("192.0.2.2")}, 30)
	if c.Len() != 1 {
		t.Fatalf("Len = %d after a periodic sweep, want 1", c.Len())
	}
}

func TestNameCacheBoundsIPs(t *testing.T) {
	c, clk := newTestNameCache(2, 0, 0)
	c.Record("a.example", []netip.Addr{addr("192.0.2.1")}, 30)
	clk.t = clk.t.Add(time.Second)
	c.Record("b.example", []netip.Addr{addr("192.0.2.2")}, 30)
	clk.t = clk.t.Add(time.Second)
	// Refresh .1 so .2 is now the oldest.
	c.Record("a.example", []netip.Addr{addr("192.0.2.1")}, 30)
	c.Record("c.example", []netip.Addr{addr("192.0.2.3")}, 30)
	if c.Len() != 2 {
		t.Fatalf("Len = %d, want 2", c.Len())
	}
	if got := c.Names(addr("192.0.2.2")); got != nil {
		t.Fatalf("oldest IP kept: %v", got)
	}
	if got := c.Names(addr("192.0.2.1")); len(got) != 1 {
		t.Fatalf("refreshed IP evicted: %v", got)
	}
}

func TestNameCacheBoundsNamesPerIP(t *testing.T) {
	c, _ := newTestNameCache(0, 2, 0)
	ip := addr("192.0.2.1")
	for _, n := range []string{"a.example", "b.example", "c.example"} {
		c.Record(n, []netip.Addr{ip}, 30)
	}
	if got, want := c.Names(ip), []string{"c.example", "b.example"}; !reflect.DeepEqual(got, want) {
		t.Fatalf("Names = %v, want %v", got, want)
	}
}

// TestSynthRecordsAnswers pins that a gateway-built A or AAAA answer
// labels its addresses.
func TestSynthRecordsAnswers(t *testing.T) {
	restore := lookupIP
	t.Cleanup(func() { lookupIP = restore })
	lookupIP = func(_ context.Context, network, _ string) ([]net.IP, error) {
		if network == "ip6" {
			return []net.IP{net.ParseIP("2001:db8::77")}, nil
		}
		return []net.IP{net.ParseIP("198.51.100.77")}, nil
	}
	a, err := New(testDB(t), DefaultCIDR4, DefaultCIDR6)
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	for _, qt := range []uint16{dns.TypeA, dns.TypeAAAA} {
		q := new(dns.Msg)
		q.SetQuestion("Synth.Example.", qt)
		if resp := a.handleQuery(q, "", ""); resp.Rcode != dns.RcodeSuccess {
			t.Fatalf("rcode = %s", dns.RcodeToString[resp.Rcode])
		}
	}
	for _, ip := range []string{"198.51.100.77", "2001:db8::77"} {
		if got := Names(addr(ip)); !reflect.DeepEqual(got, []string{"synth.example"}) {
			t.Errorf("Names(%s) = %v, want [synth.example]", ip, got)
		}
	}
}

// TestVIPAnswersNotRecorded pins that a VIP answer does not enter the
// name cache: a VIP is claimed by its endpoint, never relayed.
func TestVIPAnswersNotRecorded(t *testing.T) {
	a, err := New(testDB(t), DefaultCIDR4, DefaultCIDR6)
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	if err := a.RebuildFromPolicy(fakePolicy(t, []string{"vip-only.example:22"})); err != nil {
		t.Fatalf("Rebuild: %v", err)
	}
	q := new(dns.Msg)
	q.SetQuestion("vip-only.example.", dns.TypeA)
	resp := a.handleQuery(q, "", "")
	if len(resp.Answer) != 1 {
		t.Fatalf("answers = %d, want 1", len(resp.Answer))
	}
	v4, _ := a.VIPsFor("vip-only.example")
	if got := Names(v4); got != nil {
		t.Fatalf("Names(VIP) = %v, want nil", got)
	}
}
