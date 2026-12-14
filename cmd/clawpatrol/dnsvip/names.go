package dnsvip

import (
	"container/list"
	"net/netip"
	"strings"
	"sync"
	"time"

	"github.com/denoland/clawpatrol/internal/config"
)

// Name cache bounds. A full cache evicts the IP whose newest name is
// the oldest; a full IP evicts its oldest name.
const (
	DefaultMaxNameIPs    = 65536
	DefaultMaxNamesPerIP = 8
	// nameSweepInterval is how often Record drops expired entries.
	nameSweepInterval = time.Minute
)

// NameCache maps an address to the host names the gateway's own DNS
// answers gave it. The `net` firewall reads it to label a flow that
// carries no name of its own. It is shared by every peer: the gateway
// resolves each name the same way for all of them.
type NameCache struct {
	mu        sync.Mutex
	maxIPs    int
	maxNames  int
	extra     time.Duration
	now       func() time.Time
	byIP      map[netip.Addr]*list.Element
	order     *list.List // *ipNames, least recently recorded at the front
	lastSweep time.Time
}

type ipNames struct {
	ip    netip.Addr
	names []nameEntry // most recently recorded first
}

type nameEntry struct {
	name    string
	expires time.Time
}

// NewNameCache returns an empty cache with the given bounds. A bound of
// zero or less takes the package default. extra is added to every
// answer TTL.
func NewNameCache(maxIPs, maxNamesPerIP int, extra time.Duration) *NameCache {
	if maxIPs <= 0 {
		maxIPs = DefaultMaxNameIPs
	}
	if maxNamesPerIP <= 0 {
		maxNamesPerIP = DefaultMaxNamesPerIP
	}
	return &NameCache{
		maxIPs:   maxIPs,
		maxNames: maxNamesPerIP,
		extra:    extra,
		now:      time.Now,
		byIP:     map[netip.Addr]*list.Element{},
		order:    list.New(),
	}
}

// SetExtraTTL sets how long a name outlives its answer TTL. Entries
// already recorded keep their expiry.
func (c *NameCache) SetExtraTTL(d time.Duration) {
	c.mu.Lock()
	c.extra = d
	c.mu.Unlock()
}

// Record attaches name to every address in ips for ttl seconds plus the
// extra TTL. The name is lowercased and loses its trailing dot.
func (c *NameCache) Record(name string, ips []netip.Addr, ttl uint32) {
	name = strings.ToLower(strings.TrimSuffix(name, "."))
	if name == "" || len(ips) == 0 {
		return
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	now := c.now()
	if now.Sub(c.lastSweep) >= nameSweepInterval {
		c.sweepLocked(now)
		c.lastSweep = now
	}
	expires := now.Add(time.Duration(ttl)*time.Second + c.extra)
	for _, ip := range ips {
		if !ip.IsValid() {
			continue
		}
		ip = ip.Unmap()
		el, ok := c.byIP[ip]
		if !ok {
			for len(c.byIP) >= c.maxIPs {
				c.removeLocked(c.order.Front())
			}
			el = c.order.PushBack(&ipNames{ip: ip})
			c.byIP[ip] = el
		} else {
			c.order.MoveToBack(el)
		}
		in := el.Value.(*ipNames)
		kept := in.names[:0]
		for _, e := range in.names {
			if e.name != name {
				kept = append(kept, e)
			}
		}
		in.names = append([]nameEntry{{name: name, expires: expires}}, kept...)
		if len(in.names) > c.maxNames {
			in.names = in.names[:c.maxNames]
		}
	}
}

// Names returns the live names of ip, most recently recorded first.
func (c *NameCache) Names(ip netip.Addr) []string {
	if !ip.IsValid() {
		return nil
	}
	ip = ip.Unmap()
	c.mu.Lock()
	defer c.mu.Unlock()
	el, ok := c.byIP[ip]
	if !ok {
		return nil
	}
	now := c.now()
	var out []string
	for _, e := range el.Value.(*ipNames).names {
		if now.Before(e.expires) {
			out = append(out, e.name)
		}
	}
	return out
}

// Len reports how many addresses the cache holds, live or not.
func (c *NameCache) Len() int {
	c.mu.Lock()
	defer c.mu.Unlock()
	return len(c.byIP)
}

// Sweep drops every expired name and every address left with none.
func (c *NameCache) Sweep() {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.sweepLocked(c.now())
}

func (c *NameCache) sweepLocked(now time.Time) {
	for el := c.order.Front(); el != nil; {
		next := el.Next()
		in := el.Value.(*ipNames)
		kept := in.names[:0]
		for _, e := range in.names {
			if now.Before(e.expires) {
				kept = append(kept, e)
			}
		}
		in.names = kept
		if len(kept) == 0 {
			c.removeLocked(el)
		}
		el = next
	}
}

func (c *NameCache) removeLocked(el *list.Element) {
	if el == nil {
		return
	}
	delete(c.byIP, el.Value.(*ipNames).ip)
	c.order.Remove(el)
}

// flowNames is the cache synthIPResponse feeds.
var flowNames = NewNameCache(DefaultMaxNameIPs, DefaultMaxNamesPerIP, config.DefaultFlowNameTTL)

// Record attaches name to ips in the gateway-wide name cache.
func Record(name string, ips []netip.Addr, ttl uint32) { flowNames.Record(name, ips, ttl) }

// Names returns the live names of ip from the gateway-wide name cache.
func Names(ip netip.Addr) []string { return flowNames.Names(ip) }

// SetFlowNameTTL sets defaults.flow_name_ttl on the gateway-wide cache.
func SetFlowNameTTL(d time.Duration) { flowNames.SetExtraTTL(d) }
