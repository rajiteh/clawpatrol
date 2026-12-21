package main

import (
	"context"
	"database/sql"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"
)

func seededPeer(t *testing.T, g *Gateway, ip, pub, subject string) enrolledPeer {
	t.Helper()
	seedEnrolledPeer(t, g, ip, pub, subject, subject+"-r")
	p, err := g.enrolledPeerByIP(ip)
	if err != nil {
		t.Fatalf("enrolledPeerByIP: %v", err)
	}
	p.MetadataJSON = `{"pod_name":"agent-0","pod_namespace":"agents"}`
	return p
}

func peerHistoryRow(t *testing.T, g *Gateway, ip string) (open, ended int, lastReason string) {
	t.Helper()
	rows, err := g.db.Query(`SELECT ended_ns, end_reason FROM enrolled_peer_history WHERE peer_ip = ? ORDER BY started_ns`, ip)
	if err != nil {
		t.Fatalf("query history: %v", err)
	}
	defer func() { _ = rows.Close() }()
	for rows.Next() {
		var e sql.NullInt64
		var r sql.NullString
		if err := rows.Scan(&e, &r); err != nil {
			t.Fatalf("scan: %v", err)
		}
		if e.Valid {
			ended++
			lastReason = r.String
		} else {
			open++
		}
	}
	if err := rows.Err(); err != nil {
		t.Fatalf("iterate history: %v", err)
	}
	return open, ended, lastReason
}

func TestPeerAuditIndexLookup(t *testing.T) {
	var x peerAuditIndex
	t0 := time.Now()
	x.setOpen(&peerSession{peer: EventPeer{SessionID: "a"}, ip: "10.55.0.2", started: t0})
	if p := x.lookup("10.55.0.2", t0.Add(time.Second)); p == nil || p.SessionID != "a" {
		t.Fatalf("open session lookup = %+v", p)
	}
	if p := x.lookup("10.55.0.9", t0); p != nil {
		t.Fatalf("unknown IP matched %+v", p)
	}
	x.end("10.55.0.2", t0.Add(time.Minute))
	if p := x.lookup("10.55.0.2", t0.Add(2*time.Minute)); p == nil || p.SessionID != "a" {
		t.Fatalf("in-flight event after end = %+v, want session a", p)
	}
	if p := x.lookup("10.55.0.2", t0.Add(time.Minute+peerAuditEndedGrace+time.Second)); p != nil {
		t.Fatalf("event past grace matched %+v", p)
	}
	// A reused IP: the new session wins for new events, the old one keeps
	// events stamped before the new session started.
	x.setOpen(&peerSession{peer: EventPeer{SessionID: "b"}, ip: "10.55.0.2", started: t0.Add(3 * time.Minute)})
	if p := x.lookup("10.55.0.2", t0.Add(4*time.Minute)); p == nil || p.SessionID != "b" {
		t.Fatalf("reused IP lookup = %+v, want b", p)
	}
	if p := x.lookup("10.55.0.2", t0.Add(30*time.Second)); p == nil || p.SessionID != "a" {
		t.Fatalf("old event on reused IP = %+v, want a", p)
	}
}

func TestPeerSessionLifecycle(t *testing.T) {
	g := newEnrollmentTestGateway(t)
	p := seededPeer(t, g, "10.55.0.2", keyA, "kubernetes:agents:uid-1")

	g.startPeerSession(p, time.Now())
	if open, _, _ := peerHistoryRow(t, g, p.PeerIP); open != 1 {
		t.Fatalf("open sessions = %d, want 1", open)
	}
	// Same IP registers again (sidecar restart): old session ends.
	g.startPeerSession(p, time.Now())
	if open, ended, reason := peerHistoryRow(t, g, p.PeerIP); open != 1 || ended != 1 || reason != peerEndReregistered {
		t.Fatalf("after re-register open=%d ended=%d reason=%q", open, ended, reason)
	}

	if err := g.cleanupEnrolledPeerLocked(withPeerEndReason(context.Background(), peerEndReaped), p.PeerIP); err != nil {
		t.Fatalf("cleanup: %v", err)
	}
	if open, ended, reason := peerHistoryRow(t, g, p.PeerIP); open != 0 || ended != 2 || reason != peerEndReaped {
		t.Fatalf("after reap open=%d ended=%d reason=%q", open, ended, reason)
	}
	views, err := g.listPeerSessions(peerSessionFilter{State: "ended", Query: "agent-0"})
	if err != nil || len(views) != 2 {
		t.Fatalf("listPeerSessions = %d, %v", len(views), err)
	}
	if views[0].Metadata["pod_name"] != "agent-0" || views[0].SubjectKey != p.SubjectKey {
		t.Fatalf("view identity = %+v", views[0])
	}
}

func TestPeerEndReasonDefault(t *testing.T) {
	if r := peerEndReasonFrom(context.Background()); r != peerEndRemoved {
		t.Fatalf("default reason = %q", r)
	}
}

func TestSinkStampsPeerOnActions(t *testing.T) {
	g := newEnrollmentTestGateway(t)
	p := seededPeer(t, g, "10.55.0.2", keyA, "kubernetes:agents:uid-1")
	g.startPeerSession(p, time.Now().Add(-time.Second))

	s, err := NewSink(g.db, 8)
	if err != nil {
		t.Fatalf("NewSink: %v", err)
	}
	s.SetPeerLookup(g.peerForEvent)
	ch, cancel := s.Subscribe()
	defer cancel()

	s.Emit(Event{ID: newReqID(), Mode: "https", AgentIP: p.PeerIP, Host: "api.example.com", Method: "GET", Path: "/"})
	s.Emit(Event{ID: newReqID(), Mode: "https", AgentIP: "10.55.0.77", Host: "api.example.com", Method: "GET", Path: "/"})
	for i := 0; i < 2; i++ {
		select {
		case pkt := <-ch:
			var ev Event
			_ = json.Unmarshal(pkt.raw, &ev)
			if ev.AgentIP == p.PeerIP && (ev.Peer == nil || ev.Peer.SubjectKey != p.SubjectKey) {
				t.Fatalf("live event peer = %+v", ev.Peer)
			}
			if ev.AgentIP != p.PeerIP && ev.Peer != nil {
				t.Fatalf("non-enrolled event got peer %+v", ev.Peer)
			}
		case <-time.After(time.Second):
			t.Fatal("timed out waiting for event")
		}
	}
	if err := s.Close(context.Background()); err != nil {
		t.Fatalf("Close: %v", err)
	}

	var actionID, session, subject, name string
	if err := g.db.QueryRow(`SELECT action_id, peer_session, peer_subject, peer_name FROM actions
		WHERE agent_ip = ?`, p.PeerIP).Scan(&actionID, &session, &subject, &name); err != nil {
		t.Fatalf("read action: %v", err)
	}
	if session == "" || subject != p.SubjectKey || name != p.DisplayName {
		t.Fatalf("stamped columns = %q %q %q", session, subject, name)
	}

	// Reap the peer; the stored request still resolves to its identity.
	if err := g.cleanupEnrolledPeerLocked(withPeerEndReason(context.Background(), peerEndReaped), p.PeerIP); err != nil {
		t.Fatalf("cleanup: %v", err)
	}
	w := &webMux{g: g}
	ev, err := w.loadAction(actionID)
	if err != nil {
		t.Fatalf("loadAction: %v", err)
	}
	if ev.Peer == nil || ev.Peer.SessionID != session || ev.Peer.Metadata["pod_namespace"] != "agents" {
		t.Fatalf("loaded peer = %+v", ev.Peer)
	}
	tail, err := readTailEvents(g.db, 10)
	if err != nil {
		t.Fatalf("readTailEvents: %v", err)
	}
	var stamped int
	for _, e := range tail {
		if e.Peer != nil {
			stamped++
		}
	}
	if stamped != 1 {
		t.Fatalf("backlog events with peer = %d, want 1", stamped)
	}

	// History API: list and detail.
	rec := httptest.NewRecorder()
	w.apiPeerHistory(rec, httptest.NewRequest(http.MethodGet, peerHistoryPath+"?state=ended", nil))
	var list []peerSessionView
	if err := json.NewDecoder(rec.Body).Decode(&list); err != nil || len(list) != 1 {
		t.Fatalf("history list = %d, %v (code %d)", len(list), err, rec.Code)
	}
	if list[0].RequestCount != 1 || list[0].EndReason != peerEndReaped {
		t.Fatalf("history row = %+v", list[0])
	}
	rec = httptest.NewRecorder()
	w.apiPeerHistory(rec, httptest.NewRequest(http.MethodGet, peerHistoryPath+"/"+session, nil))
	var detail struct {
		Session peerSessionView `json:"session"`
		Actions []Event         `json:"actions"`
	}
	if err := json.NewDecoder(rec.Body).Decode(&detail); err != nil {
		t.Fatalf("decode detail: %v (code %d)", err, rec.Code)
	}
	if detail.Session.SessionID != session || len(detail.Actions) != 1 || detail.Actions[0].ID != actionID {
		t.Fatalf("detail = %+v", detail)
	}
	rec = httptest.NewRecorder()
	w.apiPeerHistory(rec, httptest.NewRequest(http.MethodGet, peerHistoryPath+"/nope", nil))
	if rec.Code != http.StatusNotFound {
		t.Fatalf("unknown session -> %d", rec.Code)
	}
}

func TestReconcilePeerSessions(t *testing.T) {
	g := newEnrollmentTestGateway(t)
	// A peer enrolled before the history table existed.
	seedEnrolledPeer(t, g, "10.55.0.2", keyA, "kubernetes:agents:uid-1", "kubernetes:agents:agent-1")
	// An open session whose peer is gone.
	if _, err := g.db.Exec(`INSERT INTO enrolled_peer_history (session_id, peer_ip, pubkey, subject_key, started_ns)
		VALUES ('stale', '10.55.0.9', ?, 'kubernetes:agents:uid-9', ?)`, keyB, time.Now().UnixNano()); err != nil {
		t.Fatalf("seed history: %v", err)
	}
	if _, err := g.reconcileEnrolledPeers(context.Background()); err != nil {
		t.Fatalf("reconcile: %v", err)
	}
	if open, _, _ := peerHistoryRow(t, g, "10.55.0.2"); open != 1 {
		t.Fatalf("pre-existing peer open sessions = %d", open)
	}
	if _, ended, reason := peerHistoryRow(t, g, "10.55.0.9"); ended != 1 || reason != peerEndMissing {
		t.Fatalf("stale session ended=%d reason=%q", ended, reason)
	}
	if p := g.peerForEvent("10.55.0.2", time.Now()); p == nil || p.SubjectKey != "kubernetes:agents:uid-1" {
		t.Fatalf("index after reconcile = %+v", p)
	}
	// A second reconcile (restart) reuses the open session.
	g.peerAudit = peerAuditIndex{}
	if _, err := g.reconcileEnrolledPeers(context.Background()); err != nil {
		t.Fatalf("reconcile again: %v", err)
	}
	if open, ended, _ := peerHistoryRow(t, g, "10.55.0.2"); open != 1 || ended != 0 {
		t.Fatalf("after restart open=%d ended=%d", open, ended)
	}
}

func TestSweepPeerHistoryKeepsReferencedSessions(t *testing.T) {
	g := newEnrollmentTestGateway(t)
	old := time.Now().Add(-48 * time.Hour).UnixNano()
	for _, id := range []string{"kept", "pruned", "open"} {
		var ended any = old
		if id == "open" {
			ended = nil
		}
		if _, err := g.db.Exec(`INSERT INTO enrolled_peer_history (session_id, peer_ip, pubkey, subject_key, started_ns, ended_ns)
			VALUES (?, '10.55.0.2', ?, 's', ?, ?)`, id, keyA, old, ended); err != nil {
			t.Fatalf("seed: %v", err)
		}
	}
	if _, err := g.db.Exec(`INSERT INTO actions (ts_ns, action_id, peer_session) VALUES (?, 'a1', 'kept')`, old); err != nil {
		t.Fatalf("seed action: %v", err)
	}
	g.sweepPeerHistory(24 * time.Hour)
	var n int
	_ = g.db.QueryRow(`SELECT COUNT(*) FROM enrolled_peer_history WHERE session_id IN ('kept','open')`).Scan(&n)
	if n != 2 {
		t.Fatalf("kept sessions = %d, want 2", n)
	}
	_ = g.db.QueryRow(`SELECT COUNT(*) FROM enrolled_peer_history WHERE session_id = 'pruned'`).Scan(&n)
	if n != 0 {
		t.Fatal("unreferenced ended session was not pruned")
	}
}
