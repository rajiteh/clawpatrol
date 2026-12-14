package broker

import (
	"context"
	"errors"
	"fmt"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

type fakeClock struct {
	mu sync.Mutex
	t  time.Time
}

func (f *fakeClock) Now() time.Time {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.t
}

func (f *fakeClock) Advance(d time.Duration) {
	f.mu.Lock()
	f.t = f.t.Add(d)
	f.mu.Unlock()
}

var (
	key = Key{"b", "n", "pod1", "", 0}
	set = Settings{MaxTTL: time.Hour, RefusalTTL: 5 * time.Second, RefreshAfter: 0.75}
	bg  = context.Background()
)

func newTestCache() (*Cache, *fakeClock) {
	fc := &fakeClock{t: time.Unix(1_700_000_000, 0)}
	c := NewCache(fc.Now)
	c.jitter = func(d time.Duration) time.Duration { return d }
	return c, fc
}

func grantOf(v string, ttl time.Duration) Grant { return Grant{Value: []byte(v), TTL: ttl} }

func okFetch(v string, ttl time.Duration, calls *atomic.Int32) Fetch {
	return func(context.Context, bool) (Grant, error) {
		calls.Add(1)
		return grantOf(v, ttl), nil
	}
}

func failFetch(err error, calls *atomic.Int32) Fetch {
	return func(context.Context, bool) (Grant, error) {
		calls.Add(1)
		return Grant{}, err
	}
}

func eventually(t *testing.T, cond func() bool) {
	t.Helper()
	for i := 0; i < 500; i++ {
		if cond() {
			return
		}
		time.Sleep(5 * time.Millisecond)
	}
	t.Fatal("condition not met")
}

func TestHitAndMiss(t *testing.T) {
	c, _ := newTestCache()
	var n atomic.Int32
	g, res, err := c.Get(bg, key, set, okFetch("v", time.Minute, &n))
	if err != nil || res.Cached || string(g.Value) != "v" {
		t.Fatal(g, res, err)
	}
	g, res, err = c.Get(bg, key, set, okFetch("w", time.Minute, &n))
	if err != nil || !res.Cached || string(g.Value) != "v" || n.Load() != 1 {
		t.Fatal(g, res, err, n.Load())
	}
	if c.Len("b") != 1 || c.Len("x") != 0 {
		t.Fatal("Len")
	}
}

func TestSingleFlight(t *testing.T) {
	c, _ := newTestCache()
	var n atomic.Int32
	release := make(chan struct{})
	f := func(context.Context, bool) (Grant, error) {
		n.Add(1)
		<-release
		return grantOf("v", time.Minute), nil
	}
	var wg sync.WaitGroup
	for i := 0; i < 20; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			g, _, err := c.Get(bg, key, set, f)
			if err != nil || string(g.Value) != "v" {
				t.Error(g, err)
			}
		}()
	}
	eventually(t, func() bool { return n.Load() == 1 })
	time.Sleep(20 * time.Millisecond)
	close(release)
	wg.Wait()
	if n.Load() != 1 {
		t.Fatalf("fetches = %d", n.Load())
	}
}

func TestWaiterCancelFetchContinues(t *testing.T) {
	c, _ := newTestCache()
	release := make(chan struct{})
	var n atomic.Int32
	f := func(context.Context, bool) (Grant, error) {
		n.Add(1)
		<-release
		return grantOf("v", time.Minute), nil
	}
	ctx, cancel := context.WithCancel(bg)
	errc := make(chan error, 1)
	go func() { _, _, err := c.Get(ctx, key, set, f); errc <- err }()
	eventually(t, func() bool { return n.Load() == 1 })
	cancel()
	err := <-errc
	if !errors.Is(err, ErrUnavailable) || !errors.Is(err, context.Canceled) {
		t.Fatal(err)
	}
	close(release)
	eventually(t, func() bool { return c.Len("b") == 1 })
}

func TestRefreshAfter(t *testing.T) {
	c, fc := newTestCache()
	var n atomic.Int32
	_, _, _ = c.Get(bg, key, set, okFetch("v1", 100*time.Second, &n))
	fc.Advance(74 * time.Second)
	_, _, _ = c.Get(bg, key, set, okFetch("v2", 100*time.Second, &n))
	if n.Load() != 1 {
		t.Fatal("refreshed too early")
	}
	fc.Advance(2 * time.Second)
	release := make(chan struct{})
	var refreshes atomic.Int32
	f := func(_ context.Context, refresh bool) (Grant, error) {
		if !refresh {
			t.Error("refresh flag not set")
		}
		refreshes.Add(1)
		<-release
		return grantOf("v2", 100*time.Second), nil
	}
	for i := 0; i < 5; i++ {
		g, res, err := c.Get(bg, key, set, f)
		if err != nil || !res.Cached || string(g.Value) != "v1" {
			t.Fatal(g, res, err)
		}
	}
	eventually(t, func() bool { return refreshes.Load() >= 1 })
	time.Sleep(20 * time.Millisecond)
	close(release)
	if refreshes.Load() != 1 {
		t.Fatalf("refreshes = %d", refreshes.Load())
	}
	eventually(t, func() bool {
		g, _, _ := c.Get(bg, key, set, f)
		return string(g.Value) == "v2"
	})
}

func primeAndRefresh(t *testing.T, fetch Fetch) (*Cache, *fakeClock) {
	t.Helper()
	c, fc := newTestCache()
	var n atomic.Int32
	_, _, _ = c.Get(bg, key, set, okFetch("v1", 100*time.Second, &n))
	fc.Advance(80 * time.Second)
	var done atomic.Bool
	wrapped := func(ctx context.Context, r bool) (Grant, error) {
		defer done.Store(true)
		return fetch(ctx, r)
	}
	_, _, _ = c.Get(bg, key, set, wrapped)
	eventually(t, done.Load)
	time.Sleep(20 * time.Millisecond)
	return c, fc
}

func TestRefreshRefusalReplacesEntry(t *testing.T) {
	var n atomic.Int32
	c, _ := primeAndRefresh(t, failFetch(&Refusal{Code: CodeDenied, Message: "no"}, &n))
	_, res, err := c.Get(bg, key, set, okFetch("x", time.Minute, &n))
	var ref *Refusal
	if !errors.As(err, &ref) || ref.Code != CodeDenied || !res.Cached {
		t.Fatal(res, err)
	}
	if c.Len("b") != 0 {
		t.Fatal("grant entry kept")
	}
}

func TestRefreshUnavailableKeepsEntryUntilExpiry(t *testing.T) {
	var n atomic.Int32
	c, fc := primeAndRefresh(t, failFetch(fmt.Errorf("%w: x", ErrUnavailable), &n))
	g, _, err := c.Get(bg, key, set, failFetch(ErrUnavailable, &n))
	if err != nil || string(g.Value) != "v1" {
		t.Fatal(g, err)
	}
	fc.Advance(21 * time.Second) // 101s since fetch
	_, _, err = c.Get(bg, key, set, failFetch(fmt.Errorf("%w: down", ErrUnavailable), &n))
	if !errors.Is(err, ErrUnavailable) {
		t.Fatal(err)
	}
}

func TestRefusalTTL(t *testing.T) {
	c, fc := newTestCache()
	var n atomic.Int32
	ref := &Refusal{Code: CodeNotConnected, Message: "m"}
	for i := 0; i < 2; i++ {
		_, res, err := c.Get(bg, key, set, failFetch(ref, &n))
		var r *Refusal
		if !errors.As(err, &r) || r.Message != "m" || res.Cached != (i == 1) {
			t.Fatal(res, err)
		}
	}
	if n.Load() != 1 {
		t.Fatal("refusal not cached")
	}
	fc.Advance(5 * time.Second)
	_, _, _ = c.Get(bg, key, set, failFetch(ref, &n))
	if n.Load() != 2 {
		t.Fatal("refusal did not expire")
	}
}

func TestRefusalTTLZeroNotStored(t *testing.T) {
	c, _ := newTestCache()
	var n atomic.Int32
	s := set
	s.RefusalTTL = 0
	for i := 0; i < 3; i++ {
		_, _, _ = c.Get(bg, key, s, failFetch(&Refusal{Code: CodeDenied}, &n))
	}
	if n.Load() != 3 {
		t.Fatal(n.Load())
	}
}

func TestUnavailableNotStored(t *testing.T) {
	c, _ := newTestCache()
	var n atomic.Int32
	for i := 0; i < 3; i++ {
		_, _, err := c.Get(bg, key, set, failFetch(fmt.Errorf("%w: x", ErrUnavailable), &n))
		if !errors.Is(err, ErrUnavailable) {
			t.Fatal(err)
		}
	}
	if n.Load() != 3 {
		t.Fatal(n.Load())
	}
}

func TestPeerGonePurges(t *testing.T) {
	c, _ := newTestCache()
	var n atomic.Int32
	k2 := Key{"other", "n2", "pod1", "", 0}
	k3 := Key{"b", "n", "pod2", "", 0}
	for _, k := range []Key{key, k2, k3} {
		_, _, _ = c.Get(bg, k, set, okFetch("v", time.Minute, &n))
	}
	k4 := Key{"b", "n4", "pod1", "", 0}
	_, _, err := c.Get(bg, k4, set, failFetch(&Refusal{Code: CodePeerGone}, &n))
	var r *Refusal
	if !errors.As(err, &r) {
		t.Fatal(err)
	}
	if c.Len("b") != 1 || c.Len("other") != 0 { // only the pod2 subject remains
		t.Fatal(c.Len("b"), c.Len("other"))
	}
	if _, res, err := c.Get(bg, k4, set, nil); !res.Cached || err == nil {
		t.Fatal("peer_gone refusal not stored")
	}
}

func TestPurgeSubject(t *testing.T) {
	c, _ := newTestCache()
	var n atomic.Int32
	_, _, _ = c.Get(bg, key, set, okFetch("v", time.Minute, &n))
	_, _, _ = c.Get(bg, Key{"b", "n", "pod2", "", 0}, set, okFetch("v", time.Minute, &n))
	c.PurgeSubject("pod1")
	if c.Len("b") != 1 {
		t.Fatal(c.Len("b"))
	}
}

func TestDropBroker(t *testing.T) {
	c, _ := newTestCache()
	var n atomic.Int32
	_, _, _ = c.Get(bg, key, set, okFetch("v", time.Minute, &n))
	_, _, _ = c.Get(bg, Key{"keep", "n", "pod1", "", 0}, set, okFetch("v", time.Minute, &n))
	c.DropBroker("b")
	if c.Len("b") != 0 || c.Len("keep") != 1 {
		t.Fatal("DropBroker")
	}
}

func TestDropBrokerDiscardsInFlight(t *testing.T) {
	c, _ := newTestCache()
	started, release := make(chan struct{}), make(chan struct{})
	f := func(context.Context, bool) (Grant, error) {
		close(started)
		<-release
		return grantOf("v", time.Minute), nil
	}
	done := make(chan struct{})
	go func() { _, _, _ = c.Get(bg, key, set, f); close(done) }()
	<-started
	c.DropBroker("b")
	close(release)
	<-done
	if c.Len("b") != 0 {
		t.Fatal("in-flight result stored after DropBroker")
	}
}

func TestDropName(t *testing.T) {
	c, _ := newTestCache()
	var n atomic.Int32
	_, _, _ = c.Get(bg, key, set, okFetch("v", time.Minute, &n))
	_, _, _ = c.Get(bg, Key{"b", "n2", "pod1", "", 0}, set, okFetch("v", time.Minute, &n))
	c.DropName("b", "n")
	if c.Len("b") != 1 {
		t.Fatal(c.Len("b"))
	}
	started, release := make(chan struct{}), make(chan struct{})
	f := func(context.Context, bool) (Grant, error) {
		close(started)
		<-release
		return grantOf("v", time.Minute), nil
	}
	done := make(chan struct{})
	go func() { _, _, _ = c.Get(bg, key, set, f); close(done) }()
	<-started
	c.DropName("b", "n")
	close(release)
	<-done
	if c.Len("b") != 1 {
		t.Fatal("in-flight result stored after DropName")
	}
}

func TestClampToMaxTTL(t *testing.T) {
	c, fc := newTestCache()
	var n atomic.Int32
	s := set
	s.MaxTTL = 10 * time.Second
	s.RefreshAfter = 1
	_, _, _ = c.Get(bg, key, s, okFetch("v", time.Hour, &n))
	fc.Advance(9 * time.Second)
	if _, res, _ := c.Get(bg, key, s, okFetch("v", time.Hour, &n)); !res.Cached {
		t.Fatal("expired early")
	}
	fc.Advance(2 * time.Second)
	if _, res, _ := c.Get(bg, key, s, okFetch("v", time.Hour, &n)); res.Cached || n.Load() != 2 {
		t.Fatal("not clamped")
	}
}

func TestSweep(t *testing.T) {
	c, fc := newTestCache()
	var n atomic.Int32
	_, _, _ = c.Get(bg, key, set, okFetch("v", 10*time.Second, &n))
	_, _, _ = c.Get(bg, Key{"b", "long", "pod1", "", 0}, set, okFetch("v", time.Minute, &n))
	_, _, _ = c.Get(bg, Key{"b", "ref", "pod1", "", 0}, set, failFetch(&Refusal{Code: CodeDenied}, &n))
	fc.Advance(11 * time.Second)
	c.Sweep()
	c.mu.Lock()
	left := len(c.entries)
	c.mu.Unlock()
	if left != 1 || c.Len("b") != 1 {
		t.Fatal(left)
	}
}

func TestRunStops(t *testing.T) {
	c, _ := newTestCache()
	ctx, cancel := context.WithCancel(bg)
	done := make(chan struct{})
	go func() { c.Run(ctx, time.Millisecond); close(done) }()
	time.Sleep(10 * time.Millisecond)
	cancel()
	select {
	case <-done:
	case <-time.After(time.Second):
		t.Fatal("Run did not stop")
	}
}

func TestSettingsChangeAppliesOnRead(t *testing.T) {
	c, fc := newTestCache()
	var n atomic.Int32
	_, _, _ = c.Get(bg, key, set, okFetch("v", time.Hour, &n))
	fc.Advance(30 * time.Second)
	short := set
	short.MaxTTL = 20 * time.Second
	if _, res, _ := c.Get(bg, key, short, okFetch("w", time.Hour, &n)); res.Cached || n.Load() != 2 {
		t.Fatal("shorter MaxTTL not applied")
	}
	// A longer MaxTTL keeps the entry valid on read.
	long := set
	long.MaxTTL = 2 * time.Hour
	fc.Advance(time.Minute)
	if _, res, _ := c.Get(bg, key, long, okFetch("w", time.Hour, &n)); !res.Cached {
		t.Fatal("entry lost")
	}
}

// blockingFetch returns a fetch that waits for release, then returns v.
func blockingFetch(v string, started chan<- struct{}, release <-chan struct{}) Fetch {
	return func(context.Context, bool) (Grant, error) {
		started <- struct{}{}
		<-release
		return grantOf(v, time.Minute), nil
	}
}

// A caller that arrives after a drop does not join the call made before
// it, and the old call's result is not stored.
func TestDropDiscardsInFlightCall(t *testing.T) {
	for name, drop := range map[string]func(*Cache){
		"broker":  func(c *Cache) { c.DropBroker(key.Broker) },
		"name":    func(c *Cache) { c.DropName(key.Broker, key.Name) },
		"subject": func(c *Cache) { c.PurgeSubject(key.SubjectKey) },
	} {
		t.Run(name, func(t *testing.T) {
			c, _ := newTestCache()
			started, release := make(chan struct{}, 1), make(chan struct{})
			oldDone := make(chan Grant, 1)
			go func() {
				g, _, _ := c.Get(bg, key, set, blockingFetch("old", started, release))
				oldDone <- g
			}()
			<-started
			drop(c)

			var n atomic.Int32
			g, _, err := c.Get(bg, key, set, okFetch("new", time.Minute, &n))
			if err != nil || string(g.Value) != "new" || n.Load() != 1 {
				t.Fatalf("after drop: %q %v calls=%d, want a new call", g.Value, err, n.Load())
			}
			close(release)
			if g := <-oldDone; string(g.Value) != "old" {
				t.Fatalf("old waiter got %q, want old", g.Value)
			}
			// The old call finished last, but its result was discarded.
			g, res, _ := c.Get(bg, key, set, nil)
			if !res.Cached || string(g.Value) != "new" {
				t.Fatalf("cache holds %q cached=%t, want new", g.Value, res.Cached)
			}
		})
	}
}

// A purge during a call keeps the result out of the cache.
func TestPurgeDiscardsLateResult(t *testing.T) {
	c, _ := newTestCache()
	started, release := make(chan struct{}, 1), make(chan struct{})
	done := make(chan struct{})
	go func() {
		_, _, _ = c.Get(bg, key, set, blockingFetch("late", started, release))
		close(done)
	}()
	<-started
	c.PurgeSubject(key.SubjectKey)
	close(release)
	<-done
	if n := c.Len(key.Broker); n != 0 {
		t.Fatalf("purged subject has %d entries after a late result", n)
	}
}

func TestBackoff(t *testing.T) {
	for _, tc := range []struct {
		n    int
		left time.Duration
		want time.Duration
	}{
		{1, time.Hour, time.Second},
		{2, time.Hour, 2 * time.Second},
		{5, time.Hour, 16 * time.Second},
		{6, time.Hour, 30 * time.Second},
		{60, time.Hour, 30 * time.Second},
		{4, 10 * time.Second, 5 * time.Second}, // half of the time left
		{1, -time.Second, 0},
	} {
		if got := backoff(tc.n, tc.left); got != tc.want {
			t.Errorf("backoff(%d, %s) = %s, want %s", tc.n, tc.left, got, tc.want)
		}
	}
	for range 100 {
		if d := jitter20(10 * time.Second); d < 8*time.Second || d > 12*time.Second {
			t.Fatalf("jitter20(10s) = %s, want within 20%%", d)
		}
	}
}

// After a failed refresh, hits serve the held grant and do not start a
// new refresh until the backoff has passed.
func TestRefreshBacksOffAfterFailure(t *testing.T) {
	var n atomic.Int32
	down := failFetch(fmt.Errorf("%w: down", ErrUnavailable), &n)
	c, fc := primeAndRefresh(t, down) // one failed refresh, 80s into a 100s grant
	refreshes := func() int32 { return n.Load() }
	waitIdle := func() {
		eventually(t, func() bool {
			c.mu.Lock()
			defer c.mu.Unlock()
			return !c.entries[key].refreshing
		})
	}
	for range 5 {
		if g, _, err := c.Get(bg, key, set, down); err != nil || string(g.Value) != "v1" {
			t.Fatal(g, err)
		}
	}
	if refreshes() != 1 {
		t.Fatalf("refreshes during backoff = %d, want 1", refreshes())
	}
	fc.Advance(time.Second)
	_, _, _ = c.Get(bg, key, set, down)
	eventually(t, func() bool { return refreshes() == 2 })
	waitIdle()
	// The second failure waits 2s.
	fc.Advance(time.Second)
	_, _, _ = c.Get(bg, key, set, down)
	if refreshes() != 2 {
		t.Fatalf("refreshed 1s after the second failure")
	}
	fc.Advance(time.Second)
	_, _, _ = c.Get(bg, key, set, down)
	eventually(t, func() bool { return refreshes() == 3 })
}

// Sweep records the grants held for each broker; Held reads them.
func TestSweepRecordsCounts(t *testing.T) {
	c, fc := newTestCache()
	if n, at := c.Held("b"); n != 0 || !at.IsZero() {
		t.Fatalf("before the first sweep: %d at %s", n, at)
	}
	var n atomic.Int32
	_, _, _ = c.Get(bg, key, set, okFetch("v", time.Minute, &n))
	_, _, _ = c.Get(bg, Key{"b", "n2", "pod1", "", 0}, set, okFetch("v", time.Hour, &n))
	_, _, _ = c.Get(bg, Key{"b", "n3", "pod1", "", 0}, set, failFetch(&Refusal{Code: CodeDenied}, &n))
	c.Sweep()
	if got, at := c.Held("b"); got != 2 || !at.Equal(fc.Now()) {
		t.Fatalf("held = %d at %s, want 2 grants (no refusal) at the sweep time", got, at)
	}
	fc.Advance(2 * time.Minute) // the 1-minute grant expires
	c.Sweep()
	if got, _ := c.Held("b"); got != 1 {
		t.Fatalf("held after expiry = %d, want 1", got)
	}
}

// A refreshed grant is timed from the start of the refresh call.
func TestRefreshTimesGrantFromCallStart(t *testing.T) {
	c, fc := newTestCache()
	var n atomic.Int32
	_, _, _ = c.Get(bg, key, set, okFetch("v1", 100*time.Second, &n))
	fc.Advance(80 * time.Second)
	slow := func(context.Context, bool) (Grant, error) {
		fc.Advance(5 * time.Second) // the call takes 5s
		return grantOf("v2", 100*time.Second), nil
	}
	_, _, _ = c.Get(bg, key, set, slow)
	eventually(t, func() bool {
		g, _, _ := c.Get(bg, key, set, nil)
		return string(g.Value) == "v2"
	})
	// 100s after the call started (80s) is 180s; the clock is at 85s.
	fc.Advance(95 * time.Second) // 180s
	c.mu.Lock()
	e := c.entries[key]
	expires, _ := e.times(set.MaxTTL, set.RefreshAfter)
	now := c.now()
	c.mu.Unlock()
	if now.Before(expires) {
		t.Fatalf("grant expires at %s, after 100s from the call start (%s)", expires, now)
	}
}
