package main

// Peer audit. An enrolled peer's wg_peers row is deleted when the peer
// is reaped, deregistered or replaced, and its IP can go to a later
// peer. enrolled_peer_history keeps one row per enrollment session, and
// peerAuditIndex stamps the session identity onto each request event, so
// the actions log stays attributable after the peer is gone.

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"log"
	"math"
	"net/http"
	"strconv"
	"strings"
	"sync"
	"time"
)

// Session end reasons, stored in enrolled_peer_history.end_reason.
const (
	peerEndReaped       = "reaped"
	peerEndDeregistered = "deregistered"
	peerEndReplaced     = "replaced"
	peerEndReregistered = "reregistered"
	peerEndRemoved      = "removed"
	peerEndMissing      = "missing"
)

// peerAuditEndedGrace is how long an ended session still attributes
// events for its IP. A request that was in flight at reap time emits its
// terminal event after the cleanup.
const peerAuditEndedGrace = 10 * time.Minute

// EventPeer is the enrollment identity of the peer that sent a request.
type EventPeer struct {
	SessionID      string            `json:"session_id"`
	SubjectKey     string            `json:"subject_key,omitempty"`
	DisplayName    string            `json:"display_name,omitempty"`
	Owner          string            `json:"owner,omitempty"`
	Profile        string            `json:"profile,omitempty"`
	AuthorizerType string            `json:"authorizer_type,omitempty"`
	AuthorizerName string            `json:"authorizer_name,omitempty"`
	Metadata       map[string]string `json:"metadata,omitempty"`
}

type peerSession struct {
	peer    EventPeer
	ip      string
	pubkey  string
	started time.Time
	ended   time.Time // zero while open
}

// peerAuditIndex maps peer IPs to enrollment sessions for event
// stamping. The zero value is ready to use.
type peerAuditIndex struct {
	mu    sync.RWMutex
	open  map[string]*peerSession // by peer IP
	ended []*peerSession          // ended within peerAuditEndedGrace, oldest first
}

func (x *peerAuditIndex) setOpen(s *peerSession) {
	x.mu.Lock()
	defer x.mu.Unlock()
	if x.open == nil {
		x.open = map[string]*peerSession{}
	}
	x.open[s.ip] = s
}

func (x *peerAuditIndex) end(ip string, at time.Time) {
	x.mu.Lock()
	defer x.mu.Unlock()
	s := x.open[ip]
	if s == nil {
		return
	}
	delete(x.open, ip)
	s.ended = at
	keep := x.ended[:0]
	for _, e := range x.ended {
		if at.Sub(e.ended) <= peerAuditEndedGrace {
			keep = append(keep, e)
		}
	}
	x.ended = append(keep, s)
}

// lookup returns the identity of the session that held ip at ts. An
// open session wins unless ts is before it started; an ended session
// matches until peerAuditEndedGrace after its end.
func (x *peerAuditIndex) lookup(ip string, ts time.Time) *EventPeer {
	if ip == "" {
		return nil
	}
	x.mu.RLock()
	defer x.mu.RUnlock()
	if s := x.open[ip]; s != nil && !ts.Before(s.started.Add(-time.Second)) {
		p := s.peer
		return &p
	}
	for i := len(x.ended) - 1; i >= 0; i-- {
		s := x.ended[i]
		if s.ip != ip || ts.Before(s.started.Add(-time.Second)) || ts.Sub(s.ended) > peerAuditEndedGrace {
			continue
		}
		p := s.peer
		return &p
	}
	return nil
}

// peerForEvent is the Sink's peer lookup.
func (g *Gateway) peerForEvent(ip string, ts time.Time) *EventPeer {
	return g.peerAudit.lookup(canonicalPeerIP(ip), ts)
}

type peerEndReasonKey struct{}

// withPeerEndReason tags ctx with the reason cleanupEnrolledPeerLocked
// records on the ended session.
func withPeerEndReason(ctx context.Context, reason string) context.Context {
	return context.WithValue(ctx, peerEndReasonKey{}, reason)
}

func peerEndReasonFrom(ctx context.Context) string {
	if ctx != nil {
		if r, ok := ctx.Value(peerEndReasonKey{}).(string); ok && r != "" {
			return r
		}
	}
	return peerEndRemoved
}

func peerFromEnrolled(sessionID string, p enrolledPeer) EventPeer {
	ep := EventPeer{
		SessionID:      sessionID,
		SubjectKey:     p.SubjectKey,
		DisplayName:    p.DisplayName,
		Owner:          p.Owner,
		Profile:        p.Profile,
		AuthorizerType: p.AuthorizerType,
		AuthorizerName: p.AuthorizerName,
	}
	ep.Metadata = decodePeerMetadata(p.MetadataJSON)
	return ep
}

func decodePeerMetadata(raw string) map[string]string {
	if raw == "" || raw == "{}" {
		return nil
	}
	var m map[string]string
	if err := json.Unmarshal([]byte(raw), &m); err != nil || len(m) == 0 {
		return nil
	}
	return m
}

// startPeerSession records a new enrollment session for p, ending any
// session still open on the same IP. Caller holds enrollmentMu. Errors
// are logged: a missing history row must not fail the registration.
func (g *Gateway) startPeerSession(p enrolledPeer, at time.Time) {
	if g == nil || g.db == nil {
		return
	}
	g.endPeerSession(p.PeerIP, peerEndReregistered, at)
	if p.MetadataJSON == "" {
		p.MetadataJSON = "{}"
	}
	id := newReqID()
	if _, err := g.db.Exec(`INSERT INTO enrolled_peer_history
		(session_id, peer_ip, pubkey, subject_key, replacement_key, display_name,
		 owner, profile, authorizer_type, authorizer_name, metadata_json, started_ns)
		VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
		id, p.PeerIP, p.PubKeyHex, p.SubjectKey, p.ReplacementKey, p.DisplayName,
		p.Owner, p.Profile, p.AuthorizerType, p.AuthorizerName, p.MetadataJSON, at.UnixNano()); err != nil {
		log.Printf("peer audit: record session for %s: %v", p.PeerIP, err)
		return
	}
	g.peerAudit.setOpen(&peerSession{peer: peerFromEnrolled(id, p), ip: p.PeerIP, pubkey: p.PubKeyHex, started: at})
	g.auditPeerSessionStart(id, p, at)
}

// endPeerSession closes the session open on ip, if any.
func (g *Gateway) endPeerSession(ip, reason string, at time.Time) {
	if g == nil || g.db == nil || ip == "" {
		return
	}
	g.auditPeerSessionsEnding(ip, reason, at)
	if _, err := g.db.Exec(`UPDATE enrolled_peer_history SET ended_ns = ?, end_reason = ?
		WHERE peer_ip = ? AND ended_ns IS NULL`, at.UnixNano(), reason, ip); err != nil {
		log.Printf("peer audit: end session for %s: %v", ip, err)
	}
	g.peerAudit.end(ip, at)
}

// reconcilePeerSessions matches persisted enrolled peers to their open
// history rows after a restart. A peer without one (enrolled before the
// history table existed) gets a session that starts at its added time.
// An open row without a peer is closed as missing. Caller holds
// enrollmentMu.
func (g *Gateway) reconcilePeerSessions(peers []enrolledPeer) {
	if g == nil || g.db == nil {
		return
	}
	open, err := openPeerSessions(g.db)
	if err != nil {
		log.Printf("peer audit: reconcile: %v", err)
		return
	}
	now := time.Now()
	live := map[string]bool{}
	for _, p := range peers {
		live[p.PeerIP] = true
		if o, ok := open[p.PeerIP]; ok && o.pubkey == p.PubKeyHex {
			g.peerAudit.setOpen(&peerSession{
				peer: peerFromEnrolled(o.id, p), ip: p.PeerIP, pubkey: p.PubKeyHex,
				started: time.Unix(0, o.startedNS),
			})
			continue
		}
		g.startPeerSession(p, time.Unix(0, p.AddedNS))
	}
	for ip := range open {
		if !live[ip] {
			g.endPeerSession(ip, peerEndMissing, now)
		}
	}
}

type openPeerSession struct {
	id, pubkey string
	startedNS  int64
}

// openPeerSessions returns the open history rows by peer IP.
func openPeerSessions(db *sql.DB) (map[string]openPeerSession, error) {
	rows, err := db.Query(`SELECT session_id, peer_ip, pubkey, started_ns FROM enrolled_peer_history
		WHERE ended_ns IS NULL`)
	if err != nil {
		return nil, err
	}
	defer func() { _ = rows.Close() }()
	open := map[string]openPeerSession{}
	for rows.Next() {
		var o openPeerSession
		var ip string
		if err := rows.Scan(&o.id, &ip, &o.pubkey, &o.startedNS); err != nil {
			return nil, err
		}
		open[ip] = o
	}
	return open, rows.Err()
}

// --- session store reads ----------------------------------------------

// peerSessionView is the dashboard/API shape of one enrollment session.
type peerSessionView struct {
	EventPeer
	PeerIP       string `json:"peer_ip"`
	PublicKey    string `json:"public_key,omitempty"`
	StartedAt    string `json:"started_at"`
	EndedAt      string `json:"ended_at,omitempty"`
	EndReason    string `json:"end_reason,omitempty"`
	RequestCount int    `json:"request_count"`
}

const peerSessionCols = `h.session_id, h.peer_ip, h.pubkey, h.subject_key, h.display_name, h.owner,
	h.profile, h.authorizer_type, h.authorizer_name, h.metadata_json, h.started_ns, h.ended_ns, h.end_reason,
	(SELECT COUNT(*) FROM actions a WHERE a.peer_session = h.session_id)`

func scanPeerSession(s interface{ Scan(...any) error }) (peerSessionView, error) {
	var (
		v                                           peerSessionView
		display, owner, profile, authT, authN, meta sql.NullString
		reason                                      sql.NullString
		startedNS                                   int64
		endedNS                                     sql.NullInt64
	)
	if err := s.Scan(&v.SessionID, &v.PeerIP, &v.PublicKey, &v.SubjectKey, &display, &owner,
		&profile, &authT, &authN, &meta, &startedNS, &endedNS, &reason, &v.RequestCount); err != nil {
		return peerSessionView{}, err
	}
	v.DisplayName, v.Owner, v.Profile = display.String, owner.String, profile.String
	v.AuthorizerType, v.AuthorizerName = authT.String, authN.String
	v.Metadata = decodePeerMetadata(meta.String)
	v.StartedAt = time.Unix(0, startedNS).UTC().Format(time.RFC3339Nano)
	if endedNS.Valid {
		v.EndedAt = time.Unix(0, endedNS.Int64).UTC().Format(time.RFC3339Nano)
	}
	v.EndReason = reason.String
	return v, nil
}

type peerSessionFilter struct {
	Subject string // exact subject_key when set
	State   string // "", "open", "ended"
	Query   string // substring of subject, name, owner, IP or metadata
	Before  string // listPeers cursor from a previous page's next
	Limit   int
}

// peerQueryClause matches history rows h whose subject, name, owner, IP
// or metadata contains q.
func peerQueryClause(q string) (string, []any) {
	like := "%" + strings.NewReplacer(`\`, `\\`, `%`, `\%`, `_`, `\_`).Replace(q) + "%"
	return `(h.subject_key LIKE ? ESCAPE '\' OR h.display_name LIKE ? ESCAPE '\'
		OR h.owner LIKE ? ESCAPE '\' OR h.peer_ip LIKE ? ESCAPE '\' OR h.metadata_json LIKE ? ESCAPE '\')`,
		[]any{like, like, like, like, like}
}

func peerLimit(n int) int {
	if n <= 0 || n > 500 {
		return 100
	}
	return n
}

func (g *Gateway) listPeerSessions(f peerSessionFilter) ([]peerSessionView, error) {
	where := []string{"1=1"}
	args := []any{}
	if f.Subject != "" {
		where = append(where, "h.subject_key = ?")
		args = append(args, f.Subject)
	}
	switch f.State {
	case "open":
		where = append(where, "h.ended_ns IS NULL")
	case "ended":
		where = append(where, "h.ended_ns IS NOT NULL")
	}
	if q := strings.TrimSpace(f.Query); q != "" {
		c, a := peerQueryClause(q)
		where = append(where, c)
		args = append(args, a...)
	}
	args = append(args, peerLimit(f.Limit))
	rows, err := g.db.Query(`SELECT `+peerSessionCols+` FROM enrolled_peer_history h
		WHERE `+strings.Join(where, " AND ")+` ORDER BY h.started_ns DESC LIMIT ?`, args...)
	if err != nil {
		return nil, err
	}
	defer func() { _ = rows.Close() }()
	out := []peerSessionView{}
	for rows.Next() {
		v, err := scanPeerSession(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, v)
	}
	return out, rows.Err()
}

// peerView aggregates the sessions of one subject, the identity the
// authorizer verified. A subject that registers again, for example after
// a bridge restart with a new key, adds a session to the same peer. The
// embedded identity is the latest session's.
type peerView struct {
	EventPeer
	PeerIPs        []string `json:"peer_ips"`
	FirstStartedAt string   `json:"first_started_at"`
	LastStartedAt  string   `json:"last_started_at"`
	EndedAt        string   `json:"ended_at,omitempty"`   // empty while a session is open
	EndReason      string   `json:"end_reason,omitempty"` // of the latest session
	Open           bool     `json:"open"`
	SessionCount   int      `json:"session_count"`
	RequestCount   int      `json:"request_count"`

	lastStartedNS string // page cursor
}

const peerGroupCols = `h.subject_key, COUNT(*), MIN(h.started_ns), MAX(h.started_ns),
	MAX(h.ended_ns IS NULL), MAX(h.ended_ns), group_concat(DISTINCT h.peer_ip),
	(SELECT COUNT(*) FROM actions a WHERE a.peer_session IN
		(SELECT y.session_id FROM enrolled_peer_history y WHERE y.subject_key = h.subject_key))`

func (g *Gateway) scanPeerGroup(s interface{ Scan(...any) error }) (peerView, error) {
	var (
		v           peerView
		subject     string
		first, last int64
		open        bool
		endedNS     sql.NullInt64
		ips         sql.NullString
	)
	if err := s.Scan(&subject, &v.SessionCount, &first, &last, &open, &endedNS, &ips, &v.RequestCount); err != nil {
		return peerView{}, err
	}
	v.FirstStartedAt = time.Unix(0, first).UTC().Format(time.RFC3339Nano)
	v.LastStartedAt = time.Unix(0, last).UTC().Format(time.RFC3339Nano)
	v.lastStartedNS = strconv.FormatInt(last, 10)
	v.Open = open
	if !open && endedNS.Valid {
		v.EndedAt = time.Unix(0, endedNS.Int64).UTC().Format(time.RFC3339Nano)
	}
	v.PeerIPs = []string{}
	if ips.String != "" {
		v.PeerIPs = strings.Split(ips.String, ",")
	}
	v.SubjectKey = subject
	return v, nil
}

// fillLatestIdentity sets v's identity and end reason from its subject's
// latest session.
func (g *Gateway) fillLatestIdentity(v *peerView) error {
	latest, err := scanPeerSession(g.db.QueryRow(`SELECT `+peerSessionCols+` FROM enrolled_peer_history h
		WHERE h.subject_key = ? ORDER BY h.started_ns DESC LIMIT 1`, v.SubjectKey))
	if err != nil {
		return err
	}
	v.EventPeer = latest.EventPeer
	v.EndReason = latest.EndReason
	return nil
}

// listPeers returns one row per subject, newest session start first, and
// the cursor of the next page ("" on the last page).
func (g *Gateway) listPeers(f peerSessionFilter) ([]peerView, string, error) {
	where, args := "1=1", []any{}
	if q := strings.TrimSpace(f.Query); q != "" {
		c, a := peerQueryClause(q)
		where = "h.subject_key IN (SELECT h.subject_key FROM enrolled_peer_history h WHERE " + c + ")"
		args = append(args, a...)
	}
	having := []string{"1=1"}
	switch f.State {
	case "open":
		having = append(having, "MAX(h.ended_ns IS NULL) = 1")
	case "ended":
		having = append(having, "MAX(h.ended_ns IS NULL) = 0")
	}
	if ns, subject, ok := parsePeerCursor(f.Before); ok {
		having = append(having, "(MAX(h.started_ns) < ? OR (MAX(h.started_ns) = ? AND h.subject_key < ?))")
		args = append(args, ns, ns, subject)
	}
	limit := peerLimit(f.Limit)
	args = append(args, limit+1)
	rows, err := g.db.Query(`SELECT `+peerGroupCols+` FROM enrolled_peer_history h
		WHERE `+where+` GROUP BY h.subject_key HAVING `+strings.Join(having, " AND ")+`
		ORDER BY MAX(h.started_ns) DESC, h.subject_key DESC LIMIT ?`, args...)
	if err != nil {
		return nil, "", err
	}
	out := []peerView{}
	err = func() error {
		defer func() { _ = rows.Close() }()
		for rows.Next() {
			v, err := g.scanPeerGroup(rows)
			if err != nil {
				return err
			}
			out = append(out, v)
		}
		return rows.Err()
	}()
	if err != nil {
		return nil, "", err
	}
	next := ""
	if len(out) > limit {
		out = out[:limit]
		next = out[limit-1].lastStartedNS + "|" + out[limit-1].SubjectKey
	}
	for i := range out {
		if err := g.fillLatestIdentity(&out[i]); err != nil {
			return nil, "", err
		}
	}
	return out, next, nil
}

// parsePeerCursor splits a "<started_ns>|<subject_key>" cursor.
func parsePeerCursor(c string) (int64, string, bool) {
	ns, subject, ok := strings.Cut(c, "|")
	if !ok {
		return 0, "", false
	}
	n, err := strconv.ParseInt(ns, 10, 64)
	return n, subject, err == nil
}

// peerBySubject returns the aggregate of one subject.
func (g *Gateway) peerBySubject(subject string) (peerView, error) {
	v, err := g.scanPeerGroup(g.db.QueryRow(`SELECT `+peerGroupCols+` FROM enrolled_peer_history h
		WHERE h.subject_key = ? GROUP BY h.subject_key`, subject))
	if err != nil {
		return peerView{}, err
	}
	return v, g.fillLatestIdentity(&v)
}

// attachEventPeers fills Peer on events read back from the actions
// table. A session whose history row was pruned keeps the copied
// subject and name.
func attachEventPeers(db *sql.DB, evs []Event) {
	if db == nil || len(evs) == 0 {
		return
	}
	byAction := map[string]peerStamp{}
	const batch = 500
	for start := 0; start < len(evs); start += batch {
		ids := make([]any, 0, batch)
		for _, e := range evs[start:min(start+batch, len(evs))] {
			if e.ID != "" {
				ids = append(ids, e.ID)
			}
		}
		if err := loadPeerStamps(db, ids, byAction); err != nil {
			log.Printf("peer audit: load event peers: %v", err)
			return
		}
	}
	if len(byAction) == 0 {
		return
	}
	sessions := map[string]*EventPeer{}
	for _, st := range byAction {
		if _, ok := sessions[st.session]; ok {
			continue
		}
		sessions[st.session] = nil
		if v, err := scanPeerSessionIdentity(db, st.session); err == nil {
			sessions[st.session] = &v
		}
	}
	for i := range evs {
		st, ok := byAction[evs[i].ID]
		if !ok {
			continue
		}
		if p := sessions[st.session]; p != nil {
			cp := *p
			evs[i].Peer = &cp
		} else {
			evs[i].Peer = &EventPeer{SessionID: st.session, SubjectKey: st.subject, DisplayName: st.name}
		}
	}
}

type peerStamp struct{ session, subject, name string }

// loadPeerStamps adds the peer columns of the given action IDs to out.
func loadPeerStamps(db *sql.DB, ids []any, out map[string]peerStamp) error {
	if len(ids) == 0 {
		return nil
	}
	ph := strings.TrimRight(strings.Repeat("?,", len(ids)), ",")
	rows, err := db.Query(`SELECT action_id, peer_session, peer_subject, peer_name FROM actions
		WHERE peer_session IS NOT NULL AND action_id IN (`+ph+`)`, ids...)
	if err != nil {
		return err
	}
	defer func() { _ = rows.Close() }()
	for rows.Next() {
		var id string
		var session, subject, name sql.NullString
		if err := rows.Scan(&id, &session, &subject, &name); err != nil {
			return err
		}
		if session.String != "" {
			out[id] = peerStamp{session.String, subject.String, name.String}
		}
	}
	return rows.Err()
}

func scanPeerSessionIdentity(db *sql.DB, id string) (EventPeer, error) {
	var (
		p                                           EventPeer
		display, owner, profile, authT, authN, meta sql.NullString
	)
	err := db.QueryRow(`SELECT session_id, subject_key, display_name, owner, profile,
		authorizer_type, authorizer_name, metadata_json FROM enrolled_peer_history WHERE session_id = ?`, id).
		Scan(&p.SessionID, &p.SubjectKey, &display, &owner, &profile, &authT, &authN, &meta)
	if err != nil {
		return EventPeer{}, err
	}
	p.DisplayName, p.Owner, p.Profile = display.String, owner.String, profile.String
	p.AuthorizerType, p.AuthorizerName = authT.String, authN.String
	p.Metadata = decodePeerMetadata(meta.String)
	return p, nil
}

// peerActions returns a page of requests from all sessions of one
// subject, newest first, without bodies or headers. before is the row ID
// cursor from a previous page (0 for the first page); next is "" on the
// last page.
func (g *Gateway) peerActions(subject string, before int64, limit int) (out []Event, next string, err error) {
	if before <= 0 {
		before = math.MaxInt64
	}
	rows, err := g.db.Query(`SELECT id, action_id, ts_ns, mode, family, agent_ip, host, method, path,
		status, bytes_in, bytes_out, ms, action, reason, endpoint, rule, credential
		FROM actions WHERE peer_session IN
			(SELECT session_id FROM enrolled_peer_history WHERE subject_key = ?)
		AND id < ? ORDER BY id DESC LIMIT ?`, subject, before, limit+1)
	if err != nil {
		return nil, "", err
	}
	defer func() { _ = rows.Close() }()
	out = []Event{}
	var lastID int64
	for rows.Next() {
		var (
			rowID                                         int64
			e                                             Event
			actionID, mode, family, agentIP, method, path sql.NullString
			status, action, reason, endpoint, rule, cred  sql.NullString
			in, ot, ms                                    sql.NullInt64
			tsNS                                          int64
		)
		if err := rows.Scan(&rowID, &actionID, &tsNS, &mode, &family, &agentIP, &e.Host, &method, &path,
			&status, &in, &ot, &ms, &action, &reason, &endpoint, &rule, &cred); err != nil {
			return nil, "", err
		}
		if len(out) == limit {
			next = strconv.FormatInt(lastID, 10)
			break
		}
		lastID = rowID
		e.ID, e.Ts = actionID.String, time.Unix(0, tsNS).UTC()
		e.Mode, e.Family, e.AgentIP = mode.String, family.String, agentIP.String
		e.Method, e.Path, e.Status = method.String, path.String, status.String
		e.In, e.Out, e.Ms = in.Int64, ot.Int64, ms.Int64
		e.Action, e.Reason = action.String, reason.String
		e.Endpoint, e.Rule, e.Credential = endpoint.String, rule.String, cred.String
		out = append(out, e)
	}
	if err := rows.Err(); err != nil {
		return nil, "", err
	}
	attachEventPeers(g.db, out)
	return out, next, nil
}

// sweepPeerHistory deletes ended sessions older than keep that no
// request row references. keep <= 0 keeps every session.
func (g *Gateway) sweepPeerHistory(keep time.Duration) {
	if g == nil || g.db == nil || keep <= 0 {
		return
	}
	cutoff := time.Now().Add(-keep).UnixNano()
	res, err := g.db.Exec(`DELETE FROM enrolled_peer_history
		WHERE ended_ns IS NOT NULL AND ended_ns < ?
		AND NOT EXISTS (SELECT 1 FROM actions a WHERE a.peer_session = enrolled_peer_history.session_id)`, cutoff)
	if err != nil {
		log.Printf("peer audit: sweep history: %v", err)
		return
	}
	if n, _ := res.RowsAffected(); n > 0 {
		log.Printf("peer audit: pruned %d ended peer session(s)", n)
	}
}

// --- dashboard API ----------------------------------------------------

const peerHistoryPath = "/api/enrollment/history"

// apiPeerHistory serves GET /api/enrollment/history (one row per
// subject) and GET /api/enrollment/history/<subject_key> (one subject,
// its sessions and its requests).
func (w *webMux) apiPeerHistory(rw http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		http.Error(rw, http.MethodGet, http.StatusMethodNotAllowed)
		return
	}
	if subject := strings.Trim(strings.TrimPrefix(r.URL.Path, peerHistoryPath), "/"); subject != "" {
		v, err := w.g.peerBySubject(subject)
		if errors.Is(err, sql.ErrNoRows) {
			http.NotFound(rw, r)
			return
		}
		if err != nil {
			failEnrollment(rw, r, err)
			return
		}
		sessions, err := w.g.listPeerSessions(peerSessionFilter{Subject: subject, Limit: 500})
		if err != nil {
			failEnrollment(rw, r, err)
			return
		}
		before, _ := strconv.ParseInt(r.URL.Query().Get("before"), 10, 64)
		limit, _ := strconv.Atoi(r.URL.Query().Get("limit"))
		actions, next, err := w.g.peerActions(subject, before, peerLimit(limit))
		if err != nil {
			failEnrollment(rw, r, err)
			return
		}
		writeJSON(rw, struct {
			Peer     peerView          `json:"peer"`
			Sessions []peerSessionView `json:"sessions"`
			Actions  []Event           `json:"actions"`
			Next     string            `json:"next,omitempty"`
		}{v, sessions, actions, next})
		return
	}
	q := r.URL.Query()
	f := peerSessionFilter{State: q.Get("state"), Query: q.Get("q"), Before: q.Get("before")}
	f.Limit, _ = strconv.Atoi(q.Get("limit"))
	peers, next, err := w.g.listPeers(f)
	if err != nil {
		failEnrollment(rw, r, err)
		return
	}
	writeJSON(rw, struct {
		Peers []peerView `json:"peers"`
		Next  string     `json:"next,omitempty"`
	}{peers, next})
}

func peerSessionCol(p *EventPeer) any {
	if p == nil || p.SessionID == "" {
		return nil
	}
	return p.SessionID
}

func peerSubjectCol(p *EventPeer) any {
	if p == nil {
		return nil
	}
	return nullStr(p.SubjectKey)
}

func peerNameCol(p *EventPeer) any {
	if p == nil {
		return nil
	}
	return nullStr(p.DisplayName)
}
