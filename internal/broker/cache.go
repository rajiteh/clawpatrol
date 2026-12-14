package broker

import (
	"context"
	"errors"
	"fmt"
	"sync"
	"time"
)

// Key identifies a cached grant. Profile is part of the key because the
// broker can decide by profile, so a profile change must not reuse a
// grant made for another profile.
type Key struct{ Broker, Name, SubjectKey, Profile string }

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

// entry is one cached result: a grant, or a refusal when refusal is set.
type entry struct {
	grant      Grant
	refusal    *Refusal
	fetchedAt  time.Time
	refusalExp time.Time
	maxTTL     time.Duration // last Settings.MaxTTL seen, used by Sweep
	refreshing bool
}

// flight is one grant call in progress. Callers for the same key wait on
// done and then read grant and err.
type flight struct {
	done  chan struct{}
	grant Grant
	err   error
}

// nameKey identifies one secret name of one broker, for DropName.
type nameKey struct{ broker, name string }

// Cache holds grants and refusals in memory.
type Cache struct {
	now func() time.Time

	// mu guards the maps below, for all keys. It is held only for map
	// reads and writes, never during a grant call: fetch runs in its own
	// goroutine, and callers wait on the flight channel, not on mu. It is
	// a leaf lock: no other lock is taken while it is held.
	mu      sync.Mutex
	entries map[Key]*entry
	flights map[Key]*flight
	// brokGen and nameGen count DropBroker and DropName calls. A grant
	// call records them when it starts; if they changed when it ends,
	// the config changed during the call and the result is not stored.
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

// held returns how long a grant stays in the cache: its ttl_seconds,
// limited to max_cache_ttl. A limit of 0 or less means no limit.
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

// gen returns the drop generations of a key. The caller holds c.mu.
func (c *Cache) gen(k Key) [2]uint64 {
	return [2]uint64{c.brokGen[k.Broker], c.nameGen[nameKey{k.Broker, k.Name}]}
}

// Get returns the grant for k, calling fetch on a miss or a refresh.
func (c *Cache) Get(ctx context.Context, k Key, s Settings, fetch Fetch) (Grant, Result, error) {
	c.mu.Lock()
	now := c.now()
	if e := c.entries[k]; e != nil {
		if e.refusal != nil {
			// A recent refusal answers without a broker call, so an agent
			// that retries does not flood the broker.
			if now.Before(e.refusalExp) {
				r := *e.refusal
				c.mu.Unlock()
				return Grant{}, Result{Cached: true}, &r
			}
			delete(c.entries, k)
		} else {
			// Settings apply on read, so a reload that lowers
			// max_cache_ttl takes effect on entries already held.
			e.maxTTL = s.MaxTTL
			expires, refreshAt := e.times(s.MaxTTL, s.RefreshAfter)
			if now.Before(expires) {
				// Past refresh_after: serve the held grant now and start
				// one background refresh, so the caller does not wait.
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
	// Miss or expired. Join the grant call in progress for this key, or
	// start one, so concurrent requests make one broker call.
	f := c.flights[k]
	if f == nil {
		f = &flight{done: make(chan struct{})}
		c.flights[k] = f
		go c.run(k, f, fetch, now, c.gen(k), s)
	}
	c.mu.Unlock()

	// Every waiter gets the result of the call, including an unavailable
	// error that store does not cache. A caller that gives up does not
	// stop the call; the result is still stored for the next caller.
	select {
	case <-f.done:
		return f.grant, Result{}, f.err
	case <-ctx.Done():
		return Grant{}, Result{}, fmt.Errorf("%w: %w", ErrUnavailable, ctx.Err())
	}
}

// run makes the grant call of a flight, stores the result unless a drop
// happened during the call, and wakes the waiters. It uses its own
// context so that one caller that gives up does not fail the others.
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

// refresh makes a background grant call for a held entry. A new grant or
// a refusal replaces the entry. An unavailable result keeps the held
// grant until it expires and clears refreshing, so the next hit tries
// again.
func (c *Cache) refresh(k Key, e *entry, fetch Fetch, gen [2]uint64, s Settings) {
	g, err := fetch(context.Background(), true)
	c.mu.Lock()
	defer c.mu.Unlock()
	// The entry was replaced, purged or dropped during the call.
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
	// An unavailable error is not stored, so the next request calls the
	// broker again. The caller still gets the error: run passes it to
	// the waiters through the flight.
	var ref *Refusal
	if !errors.As(err, &ref) {
		return
	}
	// peer_gone applies to the subject, not to one secret.
	if ref.Code == CodePeerGone {
		c.purgeSubjectLocked(k.SubjectKey)
	}
	if s.RefusalTTL > 0 {
		c.entries[k] = &entry{refusal: ref, refusalExp: c.now().Add(s.RefusalTTL)}
	}
}

// purgeSubjectLocked removes every entry for a subject. The caller
// holds c.mu.
func (c *Cache) purgeSubjectLocked(subject string) {
	for k := range c.entries {
		if k.SubjectKey == subject {
			delete(c.entries, k)
		}
	}
}

// PurgeSubject removes every entry for a subject.
func (c *Cache) PurgeSubject(subject string) {
	c.mu.Lock()
	c.purgeSubjectLocked(subject)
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
