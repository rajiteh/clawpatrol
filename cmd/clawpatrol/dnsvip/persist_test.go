package dnsvip

import (
	"context"
	"database/sql"
	"fmt"
	"maps"
	"net/netip"
	"path/filepath"
	"slices"
	"sync"
	"testing"
	"time"
)

// prodDB opens a sqlite db with the gateway's production DSN
// (busy_timeout included) and the dnsvip_allocations schema.
func prodDB(t *testing.T) *sql.DB {
	t.Helper()
	path := filepath.Join(t.TempDir(), "prod.db")
	dsn := fmt.Sprintf("file:%s?_pragma=journal_mode(WAL)&_pragma=synchronous(NORMAL)&_pragma=foreign_keys(ON)&_pragma=busy_timeout(5000)", path)
	db, err := sql.Open("sqlite", dsn)
	if err != nil {
		t.Fatalf("sql.Open: %v", err)
	}
	t.Cleanup(func() { _ = db.Close() })
	if _, err := db.Exec(`CREATE TABLE dnsvip_allocations (
		id        INTEGER PRIMARY KEY,
		hostname  TEXT NOT NULL UNIQUE,
		v4        TEXT NOT NULL UNIQUE,
		v6        TEXT NOT NULL UNIQUE
	)`); err != nil {
		t.Fatalf("create table: %v", err)
	}
	return db
}

// dbRows returns hostname by ID as stored in the DB. It also checks
// that v4/v6 match the ID under the allocator's CIDRs.
func dbRows(t *testing.T, a *Allocator, db *sql.DB) map[uint32]string {
	t.Helper()
	rows, err := db.Query(`SELECT id, hostname, v4, v6 FROM dnsvip_allocations`)
	if err != nil {
		t.Fatalf("select: %v", err)
	}
	defer func() { _ = rows.Close() }()
	out := map[uint32]string{}
	for rows.Next() {
		var (
			id           uint32
			host, v4, v6 string
		)
		if err := rows.Scan(&id, &host, &v4, &v6); err != nil {
			t.Fatalf("scan: %v", err)
		}
		w4, w6 := a.vipForID(id)
		if v4 != w4.String() || v6 != w6.String() {
			t.Errorf("row id=%d host=%q: vips %s/%s, want %s/%s", id, host, v4, v6, w4, w6)
		}
		out[id] = host
	}
	if err := rows.Err(); err != nil {
		t.Fatalf("rows: %v", err)
	}
	return out
}

// memRows returns hostname by ID from the allocator's memory.
func memRows(a *Allocator) map[uint32]string {
	a.mu.RLock()
	defer a.mu.RUnlock()
	out := map[uint32]string{}
	for h, e := range a.byName {
		out[e.ID] = h
	}
	return out
}

func assertDB(t *testing.T, a *Allocator, db *sql.DB, want map[uint32]string) {
	t.Helper()
	if got := dbRows(t, a, db); !maps.Equal(got, want) {
		t.Fatalf("db rows = %v, want %v", got, want)
	}
}

// assertRoundTrip checks that the DB matches memory and that a new
// allocator on the same DB loads the same state.
func assertRoundTrip(t *testing.T, a *Allocator, db *sql.DB) {
	t.Helper()
	mem := memRows(a)
	assertDB(t, a, db, mem)
	b, err := New(db, a.cidr4, a.cidr6)
	if err != nil {
		t.Fatalf("reopen New: %v", err)
	}
	if got := memRows(b); !maps.Equal(got, mem) {
		t.Fatalf("reopened state = %v, want %v", got, mem)
	}
	if len(b.dirty) != 0 {
		t.Fatalf("reopened allocator has dirty IDs %v", slices.Collect(maps.Keys(b.dirty)))
	}
}

// installWriteLog records the ID of every insert and delete on
// dnsvip_allocations into dnsvip_write_log.
func installWriteLog(t *testing.T, db *sql.DB) {
	t.Helper()
	for _, q := range []string{
		`CREATE TABLE dnsvip_write_log (id INTEGER NOT NULL)`,
		`CREATE TRIGGER log_ins AFTER INSERT ON dnsvip_allocations BEGIN INSERT INTO dnsvip_write_log VALUES (NEW.id); END`,
		`CREATE TRIGGER log_del AFTER DELETE ON dnsvip_allocations BEGIN INSERT INTO dnsvip_write_log VALUES (OLD.id); END`,
	} {
		if _, err := db.Exec(q); err != nil {
			t.Fatalf("%s: %v", q, err)
		}
	}
}

// takeWriteLog returns the logged IDs (sorted) and clears the log.
func takeWriteLog(t *testing.T, db *sql.DB) []uint32 {
	t.Helper()
	rows, err := db.Query(`SELECT id FROM dnsvip_write_log ORDER BY id`)
	if err != nil {
		t.Fatalf("select log: %v", err)
	}
	defer func() { _ = rows.Close() }()
	var ids []uint32
	for rows.Next() {
		var id uint32
		if err := rows.Scan(&id); err != nil {
			t.Fatalf("scan log: %v", err)
		}
		ids = append(ids, id)
	}
	if err := rows.Err(); err != nil {
		t.Fatalf("log rows: %v", err)
	}
	if _, err := db.Exec(`DELETE FROM dnsvip_write_log`); err != nil {
		t.Fatalf("clear log: %v", err)
	}
	return ids
}

// failWrites makes every insert and delete on dnsvip_allocations
// abort until the returned func is called.
func failWrites(t *testing.T, db *sql.DB) (restore func()) {
	t.Helper()
	for _, q := range []string{
		`CREATE TRIGGER fail_ins BEFORE INSERT ON dnsvip_allocations BEGIN SELECT RAISE(ABORT, 'forced failure'); END`,
		`CREATE TRIGGER fail_del BEFORE DELETE ON dnsvip_allocations BEGIN SELECT RAISE(ABORT, 'forced failure'); END`,
	} {
		if _, err := db.Exec(q); err != nil {
			t.Fatalf("%s: %v", q, err)
		}
	}
	return func() {
		t.Helper()
		for _, q := range []string{`DROP TRIGGER fail_ins`, `DROP TRIGGER fail_del`} {
			if _, err := db.Exec(q); err != nil {
				t.Fatalf("%s: %v", q, err)
			}
		}
	}
}

func idOf(t *testing.T, a *Allocator, host string) uint32 {
	t.Helper()
	a.mu.RLock()
	defer a.mu.RUnlock()
	e, ok := a.byName[host]
	if !ok {
		t.Fatalf("%q not allocated", host)
	}
	return e.ID
}

func TestFlushWritesOnlyDirtyIDs(t *testing.T) {
	db := prodDB(t)
	installWriteLog(t, db)
	a, err := New(db, DefaultCIDR4, DefaultCIDR6)
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	pol := fakePolicy(t, []string{"a.example.com:22", "b.example.com:22"}, []string{"*.amazonaws.com:22"})
	if err := a.RebuildFromPolicy(pol); err != nil {
		t.Fatalf("Rebuild: %v", err)
	}
	if got := takeWriteLog(t, db); !slices.Equal(got, []uint32{1, 2}) {
		t.Fatalf("first rebuild wrote %v, want [1 2]", got)
	}

	if !a.intercepts("s3.amazonaws.com") {
		t.Fatal("lazy allocation failed")
	}
	id := idOf(t, a, "s3.amazonaws.com")
	if got := takeWriteLog(t, db); !slices.Equal(got, []uint32{id}) {
		t.Fatalf("lazy allocation wrote %v, want [%d]", got, id)
	}

	// No change: no writes.
	if err := a.RebuildFromPolicy(pol); err != nil {
		t.Fatalf("Rebuild: %v", err)
	}
	if got := takeWriteLog(t, db); len(got) != 0 {
		t.Fatalf("no-op rebuild wrote %v", got)
	}
	assertRoundTrip(t, a, db)
}

func TestFlushFreeDeletesAndRecycleReplaces(t *testing.T) {
	db := prodDB(t)
	a, err := New(db, DefaultCIDR4, DefaultCIDR6)
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	if err := a.RebuildFromPolicy(fakePolicy(t, []string{"a.example.com:22", "b.example.com:22"})); err != nil {
		t.Fatalf("Rebuild: %v", err)
	}
	assertDB(t, a, db, map[uint32]string{1: "a.example.com", 2: "b.example.com"})

	// Free b and recycle its ID for c in one batch.
	if err := a.RebuildFromPolicy(fakePolicy(t, []string{"a.example.com:22", "c.example.com:22"})); err != nil {
		t.Fatalf("Rebuild: %v", err)
	}
	assertDB(t, a, db, map[uint32]string{1: "a.example.com", 2: "c.example.com"})

	// Free a: its row goes away.
	if err := a.RebuildFromPolicy(fakePolicy(t, []string{"c.example.com:22"})); err != nil {
		t.Fatalf("Rebuild: %v", err)
	}
	assertDB(t, a, db, map[uint32]string{2: "c.example.com"})
	assertRoundTrip(t, a, db)
}

// TestFlushHostnameMovesID builds a batch where m moves from DB id 2
// to id 1 and z takes id 2. Plain INSERT would hit the UNIQUE and PK
// constraints.
func TestFlushHostnameMovesID(t *testing.T) {
	db := prodDB(t)
	a, err := New(db, DefaultCIDR4, DefaultCIDR6)
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	if err := a.RebuildFromPolicy(fakePolicy(t, []string{"a.example.com:22", "m.example.com:22"})); err != nil {
		t.Fatalf("Rebuild: %v", err)
	}
	assertDB(t, a, db, map[uint32]string{1: "a.example.com", 2: "m.example.com"})

	restore := failWrites(t, db)
	if err := a.RebuildFromPolicy(fakePolicy(t, []string{"m.example.com:22"})); err == nil {
		t.Fatal("Rebuild with failing writes: expected error")
	}
	if err := a.RebuildFromPolicy(fakePolicy(t)); err == nil {
		t.Fatal("Rebuild with failing writes: expected error")
	}
	restore()
	// DB is still {1:a, 2:m}; free list is [1 2].
	assertDB(t, a, db, map[uint32]string{1: "a.example.com", 2: "m.example.com"})

	if err := a.RebuildFromPolicy(fakePolicy(t, []string{"m.example.com:22", "z.example.com:22"})); err != nil {
		t.Fatalf("Rebuild after restore: %v", err)
	}
	if idOf(t, a, "m.example.com") != 1 || idOf(t, a, "z.example.com") != 2 {
		t.Fatalf("unexpected IDs: %v", memRows(a))
	}
	assertRoundTrip(t, a, db)
}

func TestFlushDeletesOutOfRangeRowsAfterLoad(t *testing.T) {
	db := prodDB(t)
	a, err := New(db, DefaultCIDR4, DefaultCIDR6)
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	if err := a.RebuildFromPolicy(fakePolicy(t, []string{"x.example.com:22"})); err != nil {
		t.Fatalf("Rebuild: %v", err)
	}

	b, err := New(db, netip.MustParsePrefix("10.42.0.0/16"), netip.MustParsePrefix("fd42::/64"))
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	if err := b.RebuildFromPolicy(fakePolicy(t)); err != nil {
		t.Fatalf("Rebuild: %v", err)
	}
	assertDB(t, b, db, map[uint32]string{})
}

func TestFlushDeletesUnparsableRowsAfterLoad(t *testing.T) {
	db := prodDB(t)
	if _, err := db.Exec(`INSERT INTO dnsvip_allocations (id, hostname, v4, v6) VALUES
		(7, 'bad4.example.com', 'garbage', 'fd78::7'),
		(8, 'bad6.example.com', '10.78.0.8', 'garbage')`); err != nil {
		t.Fatalf("seed: %v", err)
	}
	a, err := New(db, DefaultCIDR4, DefaultCIDR6)
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	if err := a.RebuildFromPolicy(fakePolicy(t)); err != nil {
		t.Fatalf("Rebuild: %v", err)
	}
	assertDB(t, a, db, map[uint32]string{})
}

func TestFlushFailureKeepsDirtyAndRetries(t *testing.T) {
	db := prodDB(t)
	a, err := New(db, DefaultCIDR4, DefaultCIDR6)
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	if err := a.RebuildFromPolicy(fakePolicy(t, []string{"a.example.com:22"}, []string{"*.amazonaws.com:22"})); err != nil {
		t.Fatalf("Rebuild: %v", err)
	}

	restore := failWrites(t, db)
	// The answer still succeeds from memory.
	if !a.intercepts("s3.amazonaws.com") {
		t.Fatal("lazy allocation failed")
	}
	id := idOf(t, a, "s3.amazonaws.com")
	a.mu.RLock()
	_, dirty := a.dirty[id]
	a.mu.RUnlock()
	if !dirty {
		t.Fatalf("id %d not dirty after failed flush", id)
	}
	assertDB(t, a, db, map[uint32]string{1: "a.example.com"})
	restore()

	// The next allocation flushes both rows.
	if !a.intercepts("ec2.amazonaws.com") {
		t.Fatal("lazy allocation failed")
	}
	assertRoundTrip(t, a, db)
}

// TestReadersDoNotWaitOnDBLock holds the SQLite write lock from
// another connection while a lazy allocation flushes. Readers must
// not wait for the lock.
func TestReadersDoNotWaitOnDBLock(t *testing.T) {
	db := prodDB(t)
	a, err := New(db, DefaultCIDR4, DefaultCIDR6)
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	if err := a.RebuildFromPolicy(fakePolicy(t, []string{"a.example.com:22"}, []string{"*.amazonaws.com:22"})); err != nil {
		t.Fatalf("Rebuild: %v", err)
	}
	v4, _ := a.VIPsFor("a.example.com")

	ctx := context.Background()
	conn, err := db.Conn(ctx)
	if err != nil {
		t.Fatalf("db.Conn: %v", err)
	}
	defer func() { _ = conn.Close() }()
	if _, err := conn.ExecContext(ctx, `BEGIN IMMEDIATE`); err != nil {
		t.Fatalf("BEGIN IMMEDIATE: %v", err)
	}
	locked := true
	defer func() {
		if locked {
			_, _ = conn.ExecContext(ctx, `ROLLBACK`)
		}
	}()

	done := make(chan bool, 1)
	go func() { done <- a.intercepts("s3.amazonaws.com") }()

	// Wait until the entry is in memory, so the goroutine is in flush.
	deadline := time.Now().Add(2 * time.Second)
	for {
		if v, _ := a.VIPsFor("s3.amazonaws.com"); v.IsValid() {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("lazy allocation did not reach memory")
		}
		time.Sleep(time.Millisecond)
	}
	select {
	case <-done:
		t.Fatal("lazy allocation finished while the DB was locked")
	default:
	}

	const limit = 50 * time.Millisecond
	for range 10 {
		start := time.Now()
		host, _ := a.LookupVIP(v4.String())
		if d := time.Since(start); d > limit {
			t.Fatalf("LookupVIP took %v under DB lock", d)
		}
		if host != "a.example.com" {
			t.Fatalf("LookupVIP = %q", host)
		}
		start = time.Now()
		ok := a.intercepts("a.example.com")
		if d := time.Since(start); d > limit {
			t.Fatalf("intercepts took %v under DB lock", d)
		}
		if !ok {
			t.Fatal("intercepts(a.example.com) = false")
		}
	}

	if _, err := conn.ExecContext(ctx, `ROLLBACK`); err != nil {
		t.Fatalf("ROLLBACK: %v", err)
	}
	locked = false
	select {
	case ok := <-done:
		if !ok {
			t.Fatal("lazy allocation returned false")
		}
	case <-time.After(10 * time.Second):
		t.Fatal("lazy allocation did not finish after lock release")
	}
	id := idOf(t, a, "s3.amazonaws.com")
	if got := dbRows(t, a, db); got[id] != "s3.amazonaws.com" {
		t.Fatalf("row for id %d missing after flush: %v", id, got)
	}
	assertRoundTrip(t, a, db)
}

func TestParallelLazyAllocAndRebuild(t *testing.T) {
	db := prodDB(t)
	a, err := New(db, DefaultCIDR4, DefaultCIDR6)
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	polA := fakePolicy(t, []string{"a.example.com:22"}, []string{"*.amazonaws.com:22"})
	polB := fakePolicy(t, []string{"a.example.com:22", "b.example.com:22"}, []string{"*.amazonaws.com:22"})
	if err := a.RebuildFromPolicy(polA); err != nil {
		t.Fatalf("Rebuild: %v", err)
	}

	var wg sync.WaitGroup
	errs := make(chan error, 64)
	for g := range 16 {
		wg.Go(func() {
			for i := range 8 {
				h := fmt.Sprintf("h%d-%d.amazonaws.com", g, i)
				if !a.intercepts(h) {
					errs <- fmt.Errorf("intercepts(%q) = false", h)
				}
				a.LookupVIP("10.78.0.1")
			}
		})
	}
	wg.Go(func() {
		for i := range 6 {
			pol := polA
			if i%2 == 0 {
				pol = polB
			}
			if err := a.RebuildFromPolicy(pol); err != nil {
				errs <- fmt.Errorf("rebuild: %w", err)
			}
		}
	})
	wg.Wait()
	close(errs)
	for err := range errs {
		t.Error(err)
	}
	if got := len(memRows(a)); got != 16*8+1 {
		t.Fatalf("allocated %d names, want %d", got, 16*8+1)
	}
	if len(a.dirty) != 0 {
		t.Fatalf("dirty IDs left after all flushes: %d", len(a.dirty))
	}
	assertRoundTrip(t, a, db)
}
