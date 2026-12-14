package broker

import (
	"context"
	"errors"
	"fmt"
	"math/rand/v2"
	"sync"
	"sync/atomic"
	"time"
)

// Key identifies a cached grant. Profile is part of the key because the
// broker can decide by profile, so a profile change must not reuse a
// grant made for another profile.
type Key struct {
	Broker, Name, SubjectKey, Profile string
	// Epoch changes when the broker's identity changes. A call that read
	// the old broker state stores under the old epoch, which no new
	// request reads.
	Epoch uint64
}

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
	// refreshFails counts background refreshes that failed in a row, and
	// nextRefresh is the earliest time of the next one (see backoff).
	refreshFails int
	nextRefresh  time.Time
}

// Bounds of the wait between failed background refreshes of one entry.
const (
	refreshBackoffFirst = time.Second
	refreshBackoffCap   = 30 * time.Second
)

// flight is one grant call in progress. Callers for the same key wait on
// done and then read grant and err.
type flight struct {
	done  chan struct{}
	grant Grant
	err   error
	// discarded is set under Cache.mu when a drop or purge covers the
	// key during the call. The call's waiters still get its result, but
	// the result is not stored, and new callers start a new call.
	discarded bool
}

// Cache holds grants and refusals in memory.
type Cache struct {
	now func() time.Time
	// jitter spreads a backoff wait, so that the entries of many peers do
	// not retry a failed broker at the same time. Tests replace it.
	jitter func(time.Duration) time.Duration

	// mu guards the maps below, for all keys. It is held only for map
	// reads and writes, never during a grant call: fetch runs in its own
	// goroutine, and callers wait on the flight channel, not on mu. It is
	// a leaf lock: no other lock is taken while it is held.
	mu      sync.Mutex
	entries map[Key]*entry
	flights map[Key]*flight

	// counts is the result of the last Sweep, read without mu.
	counts atomic.Pointer[Counts]
}

// NewCache returns an empty cache. A nil now uses time.Now.
func NewCache(now func() time.Time) *Cache {
	if now == nil {
		now = time.Now
	}
	return &Cache{
		now:     now,
		jitter:  jitter20,
		entries: map[Key]*entry{},
		flights: map[Key]*flight{},
	}
}

// jitter20 returns d changed by a random amount of up to 20% either way.
func jitter20(d time.Duration) time.Duration {
	return d + time.Duration((rand.Float64()*0.4-0.2)*float64(d))
}

// backoff returns the wait after the nth failed refresh in a row: 1s,
// 2s, 4s and so on, at most 30s, and at most half the time that the held
// grant has left, so that a few tries still happen before it expires.
func backoff(n int, left time.Duration) time.Duration {
	d := refreshBackoffCap
	if n < 6 {
		d = min(refreshBackoffFirst<<(n-1), refreshBackoffCap)
	}
	return max(min(d, left/2), 0)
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
				// After a failed refresh, wait for the backoff.
				if !now.Before(refreshAt) && !e.refreshing && !now.Before(e.nextRefresh) {
					e.refreshing = true
					go c.refresh(k, e, fetch, s)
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
		go c.run(k, f, fetch, now, s)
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
// or purge discarded the flight during the call, and wakes the waiters.
// It uses its own context so that one caller that gives up does not
// fail the others.
func (c *Cache) run(k Key, f *flight, fetch Fetch, start time.Time, s Settings) {
	g, err := fetch(context.Background(), false)
	c.mu.Lock()
	if c.flights[k] == f {
		delete(c.flights, k)
	}
	if !f.discarded {
		c.store(k, g, err, start, s)
	}
	c.mu.Unlock()
	f.grant, f.err = g, err
	close(f.done)
}

// refresh makes a background grant call for a held entry. A new grant or
// a refusal replaces the entry. An unavailable result keeps the held
// grant until it expires, and the next refresh waits for the backoff.
func (c *Cache) refresh(k Key, e *entry, fetch Fetch, s Settings) {
	// The grant's TTL counts from the broker's answer, which comes after
	// the call starts; time it from the start, as run does, so the cache
	// never holds it longer than the broker allowed.
	start := c.now()
	g, err := fetch(context.Background(), true)
	c.mu.Lock()
	defer c.mu.Unlock()
	// The entry was replaced, purged or dropped during the call: every
	// drop and purge deletes the entry, so this check covers them all.
	if c.entries[k] != e {
		return
	}
	var ref *Refusal
	if err == nil || errors.As(err, &ref) {
		delete(c.entries, k)
		c.store(k, g, err, start, s)
		return
	}
	now := c.now()
	expires, _ := e.times(s.MaxTTL, s.RefreshAfter)
	e.refreshing = false
	e.refreshFails++
	e.nextRefresh = now.Add(c.jitter(backoff(e.refreshFails, expires.Sub(now))))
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

// purgeSubjectLocked removes every entry and in-flight call for a
// subject. The caller holds c.mu.
func (c *Cache) purgeSubjectLocked(subject string) {
	c.dropLocked(func(k Key) bool { return k.SubjectKey == subject })
}

// dropLocked removes the entries that match, and discards the in-flight
// calls that match so that their results are not stored and new callers
// do not join them. The caller holds c.mu.
func (c *Cache) dropLocked(match func(Key) bool) {
	for k := range c.entries {
		if match(k) {
			delete(c.entries, k)
		}
	}
	for k, f := range c.flights {
		if match(k) {
			f.discarded = true
			delete(c.flights, k)
		}
	}
}

// PurgeSubject removes every entry for a subject.
func (c *Cache) PurgeSubject(subject string) {
	c.mu.Lock()
	c.purgeSubjectLocked(subject)
	c.mu.Unlock()
}

// DropBroker removes the broker's entries and discards its in-flight calls.
func (c *Cache) DropBroker(name string) {
	c.mu.Lock()
	c.dropLocked(func(k Key) bool { return k.Broker == name })
	c.mu.Unlock()
}

// DropName removes the entries of one secret and discards its in-flight calls.
func (c *Cache) DropName(broker, name string) {
	c.mu.Lock()
	c.dropLocked(func(k Key) bool { return k.Broker == broker && k.Name == name })
	c.mu.Unlock()
}

// Counts is the number of grants held for each broker at one time.
type Counts struct {
	ByBroker map[string]int
	At       time.Time
}

// Sweep removes expired entries and records the grants that remain for
// each broker. It already walks every entry, so the counts cost the
// dashboard nothing.
func (c *Cache) Sweep() {
	c.mu.Lock()
	defer c.mu.Unlock()
	now := c.now()
	byBroker := map[string]int{}
	for k, e := range c.entries {
		if e.refusal != nil {
			if !now.Before(e.refusalExp) {
				delete(c.entries, k)
			}
			continue
		}
		if exp, _ := e.times(e.maxTTL, 0); !now.Before(exp) {
			delete(c.entries, k)
			continue
		}
		byBroker[k.Broker]++
	}
	c.counts.Store(&Counts{ByBroker: byBroker, At: now})
}

// Held returns the grants held for a broker at the last sweep, and the
// time of that sweep. It does not take the cache lock. The time is zero
// before the first sweep.
func (c *Cache) Held(broker string) (int, time.Time) {
	snap := c.counts.Load()
	if snap == nil {
		return 0, time.Time{}
	}
	return snap.ByBroker[broker], snap.At
}

// Run sweeps once, then on a ticker until ctx is done.
func (c *Cache) Run(ctx context.Context, every time.Duration) {
	c.Sweep()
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

// Len returns the number of grant entries held for a broker, including
// expired entries that no sweep has removed yet. It walks every entry
// under the cache lock; the dashboard uses Held.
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
