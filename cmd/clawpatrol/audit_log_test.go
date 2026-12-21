package main

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/denoland/clawpatrol/internal/config"
)

func readAuditFile(t *testing.T, path string) []auditRecord {
	t.Helper()
	f, err := os.Open(path)
	if err != nil {
		t.Fatalf("open audit file: %v", err)
	}
	defer func() { _ = f.Close() }()
	var out []auditRecord
	sc := bufio.NewScanner(f)
	sc.Buffer(make([]byte, 0, 1<<20), 1<<20)
	for sc.Scan() {
		var r auditRecord
		if err := json.Unmarshal(sc.Bytes(), &r); err != nil {
			t.Fatalf("bad line %q: %v", sc.Text(), err)
		}
		out = append(out, r)
	}
	return out
}

func closeAudit(t *testing.T, a *auditLog) {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	if err := a.Close(ctx); err != nil {
		t.Fatalf("Close: %v", err)
	}
}

func auditTestEvent() Event {
	return Event{
		ID: newReqID(), Ts: time.Now().UTC(), Mode: "https", AgentIP: "10.55.0.2",
		Host: "api.example.com", Method: "POST", Path: "/v1", Status: "200",
		ReqBody: "secret body", RespBody: "resp", ReqHeaders: map[string]string{"X-A": "1"},
		Peer: &EventPeer{SessionID: "s1", SubjectKey: "kubernetes:agents:uid-1"},
	}
}

func TestAuditLogFileStripsBodiesByDefault(t *testing.T) {
	path := filepath.Join(t.TempDir(), "audit", "audit.jsonl")
	a, err := newAuditLog(&config.AuditLogBlock{Path: path})
	if err != nil {
		t.Fatalf("newAuditLog: %v", err)
	}
	a.request(auditTestEvent())
	closeAudit(t, a)

	if fi, err := os.Stat(path); err != nil || fi.Mode().Perm() != 0o600 {
		t.Fatalf("audit file mode: %v %v", fi, err)
	}
	recs := readAuditFile(t, path)
	if len(recs) != 1 || recs[0].Kind != auditKindRequest || recs[0].Request == nil {
		t.Fatalf("records = %+v", recs)
	}
	r := recs[0].Request
	if r.ReqBody != "" || r.RespBody != "" || r.ReqHeaders != nil {
		t.Fatalf("bodies/headers exported by default: %+v", r)
	}
	if r.Peer == nil || r.Peer.SubjectKey != "kubernetes:agents:uid-1" || r.Host != "api.example.com" {
		t.Fatalf("request record = %+v", r)
	}
}

func TestAuditLogIncludesBodiesWhenAsked(t *testing.T) {
	path := filepath.Join(t.TempDir(), "audit.jsonl")
	a, err := newAuditLog(&config.AuditLogBlock{Path: path, IncludeBodies: true, IncludeHeaders: true})
	if err != nil {
		t.Fatalf("newAuditLog: %v", err)
	}
	a.request(auditTestEvent())
	closeAudit(t, a)
	r := readAuditFile(t, path)[0].Request
	if r.ReqBody != "secret body" || r.ReqHeaders["X-A"] != "1" {
		t.Fatalf("include flags ignored: %+v", r)
	}
}

// blockingWriter holds every Write until release closes.
type blockingWriter struct {
	release chan struct{}
	buf     bytes.Buffer
}

func (w *blockingWriter) Write(p []byte) (int, error) {
	<-w.release
	return w.buf.Write(p)
}

func TestAuditLogStdout(t *testing.T) {
	r, w, err := os.Pipe()
	if err != nil {
		t.Fatalf("pipe: %v", err)
	}
	prev := os.Stdout
	os.Stdout = w
	a, err := newAuditLog(&config.AuditLogBlock{Path: "-"})
	os.Stdout = prev
	if err != nil {
		t.Fatalf("newAuditLog: %v", err)
	}
	a.request(auditTestEvent())
	closeAudit(t, a)
	_ = w.Close()
	line, _ := io.ReadAll(r)
	var rec auditRecord
	if err := json.Unmarshal(bytes.TrimSpace(line), &rec); err != nil || rec.Kind != auditKindRequest {
		t.Fatalf("stdout record %q: %v", line, err)
	}
}

func TestAuditLogDropsWhenQueueFull(t *testing.T) {
	w := &blockingWriter{release: make(chan struct{})}
	a := &auditLog{ch: make(chan []byte, 2), out: w, done: make(chan struct{})}
	go a.run()
	for i := 0; i < 10; i++ {
		a.request(auditTestEvent())
	}
	if a.queueDrops.Load() == 0 {
		t.Fatal("no drops counted on a full queue")
	}
	close(w.release)
	closeAudit(t, a)
	// After Close, writes are ignored without panicking.
	a.request(auditTestEvent())
}

func TestAuditLogPeerSessionsAndSink(t *testing.T) {
	g := newEnrollmentTestGateway(t)
	path := filepath.Join(t.TempDir(), "audit.jsonl")
	sink, err := NewSink(g.db, 8)
	if err != nil {
		t.Fatalf("NewSink: %v", err)
	}
	g.sink = sink
	sink.SetPeerLookup(g.peerForEvent)
	startAuditLog(&config.Gateway{Settings: &config.GatewaySettings{AuditLog: &config.AuditLogBlock{Path: path}}}, sink)

	p := seededPeer(t, g, "10.55.0.2", keyA, "kubernetes:agents:uid-1")
	g.startPeerSession(p, time.Now())
	sink.Emit(Event{ID: newReqID(), Mode: "https", AgentIP: p.PeerIP, Host: "api.example.com"})
	sink.Emit(Event{ID: newReqID(), Phase: "start", Mode: "https", AgentIP: p.PeerIP, Host: "skipped.example.com"})
	// Let drain persist the request before the peer goes away.
	deadline := time.Now().Add(2 * time.Second)
	for {
		var n int
		_ = g.db.QueryRow(`SELECT COUNT(*) FROM actions`).Scan(&n)
		if n == 1 || time.Now().After(deadline) {
			break
		}
		time.Sleep(10 * time.Millisecond)
	}
	if err := g.cleanupEnrolledPeerLocked(withPeerEndReason(context.Background(), peerEndReaped), p.PeerIP); err != nil {
		t.Fatalf("cleanup: %v", err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	if err := sink.Close(ctx); err != nil {
		t.Fatalf("sink Close: %v", err)
	}

	recs := readAuditFile(t, path)
	var kinds []string
	for _, r := range recs {
		kinds = append(kinds, r.Kind)
	}
	want := []string{auditKindSessionStart, auditKindRequest, auditKindSessionEnd}
	if strings.Join(kinds, ",") != strings.Join(want, ",") {
		t.Fatalf("record kinds = %v, want %v", kinds, want)
	}
	start, req, end := recs[0].Session, recs[1].Request, recs[2].Session
	if start.SubjectKey != p.SubjectKey || start.Metadata["pod_name"] != "agent-0" || start.PeerIP != p.PeerIP {
		t.Fatalf("start record = %+v", start)
	}
	if req.Peer == nil || req.Peer.SessionID != start.SessionID {
		t.Fatalf("request peer = %+v, want session %s", req.Peer, start.SessionID)
	}
	if end.SessionID != start.SessionID || end.EndReason != peerEndReaped || end.EndedAt == nil {
		t.Fatalf("end record = %+v", end)
	}
}
