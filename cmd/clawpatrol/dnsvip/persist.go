package dnsvip

import (
	"fmt"
	"slices"
)

// markDirtyLocked records that the DB row for id no longer matches
// memory. Caller holds a.mu for writing.
func (a *Allocator) markDirtyLocked(id uint32) {
	a.dirty[id] = struct{}{}
}

// entryByIDLocked returns the live entry for id, or nil when id is
// free. Caller holds a.mu.
func (a *Allocator) entryByIDLocked(id uint32) *entry {
	if _, ok := a.used[id]; !ok {
		return nil
	}
	v4, _ := a.vipForID(id)
	return a.byV4[v4]
}

// dirtyRow is a snapshot of one dirty ID. A nil e means delete.
type dirtyRow struct {
	id uint32
	e  *entry
}

// flush writes the dirty IDs to the DB. It snapshots them under a.mu
// and does the DB I/O after it releases a.mu, so readers never wait
// on SQLite. writeMu keeps flushes in order. On error the IDs stay
// dirty and the next flush retries them.
func (a *Allocator) flush() error {
	if a.db == nil {
		return nil
	}
	a.writeMu.Lock()
	defer a.writeMu.Unlock()

	a.mu.Lock()
	if len(a.dirty) == 0 {
		a.mu.Unlock()
		return nil
	}
	ids := make([]uint32, 0, len(a.dirty))
	for id := range a.dirty {
		ids = append(ids, id)
	}
	slices.Sort(ids)
	rows := make([]dirtyRow, len(ids))
	for i, id := range ids {
		rows[i].id = id
		if e := a.entryByIDLocked(id); e != nil {
			c := *e
			rows[i].e = &c
		}
	}
	a.dirty = map[uint32]struct{}{}
	a.mu.Unlock()

	if err := a.writeRows(rows); err != nil {
		a.mu.Lock()
		for _, id := range ids {
			a.markDirtyLocked(id)
		}
		a.mu.Unlock()
		return err
	}
	return nil
}

// writeRows applies rows in one tx. Deletes go first. INSERT OR
// REPLACE also removes a stale row that holds the same hostname or
// VIP under another ID.
func (a *Allocator) writeRows(rows []dirtyRow) error {
	tx, err := a.db.Begin()
	if err != nil {
		return fmt.Errorf("dnsvip: begin tx: %w", err)
	}
	defer func() { _ = tx.Rollback() }()
	for _, r := range rows {
		if r.e != nil {
			continue
		}
		if _, err := tx.Exec(`DELETE FROM dnsvip_allocations WHERE id = ?`, r.id); err != nil {
			return fmt.Errorf("dnsvip: delete id=%d: %w", r.id, err)
		}
	}
	for _, r := range rows {
		if r.e == nil {
			continue
		}
		if _, err := tx.Exec(
			`INSERT OR REPLACE INTO dnsvip_allocations (id, hostname, v4, v6) VALUES (?, ?, ?, ?)`,
			r.e.ID, r.e.Hostname, r.e.V4.String(), r.e.V6.String(),
		); err != nil {
			return fmt.Errorf("dnsvip: upsert id=%d host=%q: %w", r.e.ID, r.e.Hostname, err)
		}
	}
	if err := tx.Commit(); err != nil {
		return fmt.Errorf("dnsvip: commit: %w", err)
	}
	return nil
}
