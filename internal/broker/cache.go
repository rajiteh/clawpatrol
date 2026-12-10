package broker

import (
	"context"
	"errors"
	"fmt"
	"sync"
	"time"
)

// Key identifies a cached grant.
type Key struct{ Broker, Name, PodUID string }

// Settings are the cache limits for one Get call. They apply on read.
type Settings struct {
	MaxTTL       time.Duration // max_cache_ttl
	RefusalTTL   time.Duration // refusal_cache_ttl; 0 means refusals are not stored
	RefreshAfter float64       // fraction of the held TTL
}

// Fetch performs one grant call. refresh reports a background refresh.
type Fetch func(ctx context.Context, refresh bool) (Grant, error)

// Result describes how Get served a call.
type Result struct{ Cached bool }

type entry struct {
	grant      Grant
	refusal    *Refusal
	fetchedAt  time.Time
	refusalExp time.Time
	maxTTL     time.Duration // last Settings.MaxTTL seen, used by Sweep
	refreshing bool
}

type flight struct {
	done  chan struct{}
	grant Grant
	err   error
}

type nameKey struct{ broker, name string }

// Cache holds grants and refusals in memory.
type Cache struct {
	now func() time.Time

	mu      sync.Mutex // leaf lock: fetch is never called while held
	entries map[Key]*entry
	flights map[Key]*flight
	brokGen map[string]uint64
	nameGen map[nameKey]uint64
}

// NewCache returns an empty cache. A nil now uses time.Now.
func NewCache(now func() time.Time) *Cache {
	if now == nil {
		now = time.Now
	}
	return &Cache{
		now:     now,
		entries: map[Key]*entry{},
		flights: map[Key]*flight{},
		brokGen: map[string]uint64{},
		nameGen: map[nameKey]uint64{},
	}
}

func held(g Grant, limit time.Duration) time.Duration {
	h := g.TTL
	if limit > 0 && limit < h {
		h = limit
	}
	return h
}

// times returns expiry and refresh instants of a grant entry.
func (e *entry) times(limit time.Duration, frac float64) (expires, refreshAt time.Time) {
	h := held(e.grant, limit)
	return e.fetchedAt.Add(h), e.fetchedAt.Add(time.Duration(frac * float64(h)))
}

func (c *Cache) gen(k Key) [2]uint64 {
	return [2]uint64{c.brokGen[k.Broker], c.nameGen[nameKey{k.Broker, k.Name}]}
}

// Get returns the grant for k, calling fetch on a miss or a refresh.
func (c *Cache) Get(ctx context.Context, k Key, s Settings, fetch Fetch) (Grant, Result, error) {
	c.mu.Lock()
	now := c.now()
	if e := c.entries[k]; e != nil {
		if e.refusal != nil {
			if now.Before(e.refusalExp) {
				r := *e.refusal
				c.mu.Unlock()
				return Grant{}, Result{Cached: true}, &r
			}
			delete(c.entries, k)
		} else {
			e.maxTTL = s.MaxTTL
			expires, refreshAt := e.times(s.MaxTTL, s.RefreshAfter)
			if now.Before(expires) {
				if !now.Before(refreshAt) && !e.refreshing {
					e.refreshing = true
					go c.refresh(k, e, fetch, c.gen(k), s)
				}
				g := e.grant
				c.mu.Unlock()
				return g, Result{Cached: true}, nil
			}
			delete(c.entries, k)
		}
	}
	f := c.flights[k]
	if f == nil {
		f = &flight{done: make(chan struct{})}
		c.flights[k] = f
		go c.run(k, f, fetch, now, c.gen(k), s)
	}
	c.mu.Unlock()

	select {
	case <-f.done:
		return f.grant, Result{}, f.err
	case <-ctx.Done():
		return Grant{}, Result{}, fmt.Errorf("%w: %w", ErrUnavailable, ctx.Err())
	}
}

func (c *Cache) run(k Key, f *flight, fetch Fetch, start time.Time, gen [2]uint64, s Settings) {
	g, err := fetch(context.Background(), false)
	c.mu.Lock()
	if c.flights[k] == f {
		delete(c.flights, k)
	}
	if c.gen(k) == gen {
		c.store(k, g, err, start, s)
	}
	c.mu.Unlock()
	f.grant, f.err = g, err
	close(f.done)
}

func (c *Cache) refresh(k Key, e *entry, fetch Fetch, gen [2]uint64, s Settings) {
	g, err := fetch(context.Background(), true)
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.entries[k] != e || c.gen(k) != gen {
		return
	}
	var ref *Refusal
	if err == nil || errors.As(err, &ref) {
		delete(c.entries, k)
		c.store(k, g, err, c.now(), s)
		return
	}
	e.refreshing = false
}

// store records a fetch result. The caller holds c.mu.
func (c *Cache) store(k Key, g Grant, err error, fetchedAt time.Time, s Settings) {
	if err == nil {
		c.entries[k] = &entry{grant: g, fetchedAt: fetchedAt, maxTTL: s.MaxTTL}
		return
	}
	var ref *Refusal
	if !errors.As(err, &ref) {
		return
	}
	if ref.Code == CodePodGone {
		c.purgePodLocked(k.PodUID)
	}
	if s.RefusalTTL > 0 {
		c.entries[k] = &entry{refusal: ref, refusalExp: c.now().Add(s.RefusalTTL)}
	}
}

func (c *Cache) purgePodLocked(uid string) {
	for k := range c.entries {
		if k.PodUID == uid {
			delete(c.entries, k)
		}
	}
}

// PurgePod removes every entry for a pod.
func (c *Cache) PurgePod(uid string) {
	c.mu.Lock()
	c.purgePodLocked(uid)
	c.mu.Unlock()
}

// DropBroker removes the broker's entries and discards its in-flight results.
func (c *Cache) DropBroker(name string) {
	c.mu.Lock()
	c.brokGen[name]++
	for k := range c.entries {
		if k.Broker == name {
			delete(c.entries, k)
		}
	}
	c.mu.Unlock()
}

// DropName removes the entries of one secret and discards its in-flight results.
func (c *Cache) DropName(broker, name string) {
	c.mu.Lock()
	c.nameGen[nameKey{broker, name}]++
	for k := range c.entries {
		if k.Broker == broker && k.Name == name {
			delete(c.entries, k)
		}
	}
	c.mu.Unlock()
}

// Sweep removes expired entries.
func (c *Cache) Sweep() {
	c.mu.Lock()
	defer c.mu.Unlock()
	now := c.now()
	for k, e := range c.entries {
		if e.refusal != nil {
			if !now.Before(e.refusalExp) {
				delete(c.entries, k)
			}
			continue
		}
		if exp, _ := e.times(e.maxTTL, 0); !now.Before(exp) {
			delete(c.entries, k)
		}
	}
}

// Run sweeps on a ticker until ctx is done.
func (c *Cache) Run(ctx context.Context, every time.Duration) {
	t := time.NewTicker(every)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
			c.Sweep()
		}
	}
}

// Len returns the number of grant entries held for a broker.
func (c *Cache) Len(broker string) int {
	c.mu.Lock()
	defer c.mu.Unlock()
	n := 0
	for k, e := range c.entries {
		if k.Broker == broker && e.refusal == nil {
			n++
		}
	}
	return n
}
