package main

// Audit log export (gateway.audit_log). Writes each persisted request
// event and each enrolled peer session start and end as one JSON line
// to a file or stdout. Export never blocks request handling: a full
// queue drops records and counts them.

import (
	"context"
	"database/sql"
	"encoding/json"
	"fmt"
	"io"
	"log"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/denoland/clawpatrol/internal/config"
)

// Audit record kinds.
const (
	auditKindRequest      = "request"
	auditKindSessionStart = "peer_session_started"
	auditKindSessionEnd   = "peer_session_ended"
)

const auditDropLogInterval = time.Minute

type auditRecord struct {
	Ts      time.Time         `json:"ts"`
	Kind    string            `json:"kind"`
	Gateway string            `json:"gateway,omitempty"`
	Request *Event            `json:"request,omitempty"`
	Session *auditPeerSession `json:"session,omitempty"`
}

type auditPeerSession struct {
	EventPeer
	PeerIP    string     `json:"peer_ip"`
	PublicKey string     `json:"public_key,omitempty"`
	StartedAt time.Time  `json:"started_at"`
	EndedAt   *time.Time `json:"ended_at,omitempty"`
	EndReason string     `json:"end_reason,omitempty"`
}

type auditLog struct {
	ch        chan []byte
	out       io.Writer
	closeFile func() error

	includeHeaders bool
	includeBodies  bool
	host           string

	queueDrops   atomic.Uint64 // queue full
	failedWrites atomic.Uint64 // write failed
	lastErr      atomic.Value  // string

	closed    atomic.Bool
	closeOnce sync.Once
	done      chan struct{}
}

func newAuditLog(cfg *config.AuditLogBlock) (*auditLog, error) {
	queue := cfg.QueueSize
	if queue <= 0 {
		queue = config.AuditLogDefaultQueueSize
	}
	a := &auditLog{
		ch:             make(chan []byte, queue),
		includeHeaders: cfg.IncludeHeaders,
		includeBodies:  cfg.IncludeBodies,
		done:           make(chan struct{}),
	}
	a.host, _ = os.Hostname()
	if path := strings.TrimSpace(cfg.Path); path == "-" {
		a.out = os.Stdout
	} else {
		if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
			return nil, err
		}
		f, err := os.OpenFile(path, os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0o600)
		if err != nil {
			return nil, err
		}
		a.out, a.closeFile = f, f.Close
	}
	go a.run()
	return a, nil
}

// request queues the record of one persisted request event.
func (a *auditLog) request(e Event) {
	if a == nil {
		return
	}
	if !a.includeBodies {
		e.ReqBody, e.RespBody = "", ""
	}
	if !a.includeHeaders {
		e.ReqHeaders, e.RespHeaders = nil, nil
	}
	e.Frame, e.Direction = "", ""
	a.write(auditRecord{Ts: e.Ts, Kind: auditKindRequest, Request: &e})
}

// session queues a peer session start or end record.
func (a *auditLog) session(kind string, s auditPeerSession, at time.Time) {
	if a == nil {
		return
	}
	a.write(auditRecord{Ts: at.UTC(), Kind: kind, Session: &s})
}

func (a *auditLog) write(rec auditRecord) {
	if a.closed.Load() {
		return
	}
	rec.Gateway = a.host
	line, err := json.Marshal(rec)
	if err != nil {
		a.fail(err)
		return
	}
	defer func() {
		// Close can race the closed check; a send on the closed channel
		// counts as a drop.
		if recover() != nil {
			a.queueDrops.Add(1)
		}
	}()
	select {
	case a.ch <- append(line, '\n'):
	default:
		a.queueDrops.Add(1)
	}
}

func (a *auditLog) fail(err error) {
	a.failedWrites.Add(1)
	a.lastErr.Store(err.Error())
}

func (a *auditLog) run() {
	t := time.NewTicker(auditDropLogInterval)
	defer t.Stop()
	var reported [2]uint64
	for {
		select {
		case line, ok := <-a.ch:
			if !ok {
				if a.closeFile != nil {
					_ = a.closeFile()
				}
				a.logDrops(&reported)
				close(a.done)
				return
			}
			if _, err := a.out.Write(line); err != nil {
				a.fail(err)
			}
		case <-t.C:
			a.logDrops(&reported)
		}
	}
}

func (a *auditLog) logDrops(reported *[2]uint64) {
	q, f := a.queueDrops.Load(), a.failedWrites.Load()
	if q == reported[0] && f == reported[1] {
		return
	}
	msg := fmt.Sprintf("audit_log: %d record(s) dropped on a full queue, %d failed to write", q-reported[0], f-reported[1])
	if e, _ := a.lastErr.Load().(string); e != "" && f != reported[1] {
		msg += "; last error: " + e
	}
	log.Print(msg)
	reported[0], reported[1] = q, f
}

// Close stops accepting records and waits, bounded by ctx, for the
// queued ones to be written.
func (a *auditLog) Close(ctx context.Context) error {
	if a == nil {
		return nil
	}
	a.closeOnce.Do(func() {
		a.closed.Store(true)
		close(a.ch)
	})
	select {
	case <-a.done:
		return nil
	case <-ctx.Done():
		log.Printf("audit_log: shutdown before all queued records were written")
		return ctx.Err()
	}
}

// --- gateway hooks ------------------------------------------------------

func (g *Gateway) auditLog() *auditLog {
	if g == nil || g.sink == nil {
		return nil
	}
	return g.sink.audit.Load()
}

// auditPeerSessionStart records the start of an enrollment session.
func (g *Gateway) auditPeerSessionStart(sessionID string, p enrolledPeer, at time.Time) {
	a := g.auditLog()
	if a == nil {
		return
	}
	a.session(auditKindSessionStart, auditPeerSession{
		EventPeer: peerFromEnrolled(sessionID, p),
		PeerIP:    p.PeerIP,
		PublicKey: p.PubKeyHex,
		StartedAt: at.UTC(),
	}, at)
}

// auditPeerSessionsEnding records the end of every session open on ip.
// Call before the history rows are closed.
func (g *Gateway) auditPeerSessionsEnding(ip, reason string, at time.Time) {
	a := g.auditLog()
	if a == nil || g.db == nil {
		return
	}
	sessions, err := openPeerSessionsForIP(g.db, ip)
	if err != nil {
		log.Printf("audit_log: read open sessions for %s: %v", ip, err)
		return
	}
	ended := at.UTC()
	for _, s := range sessions {
		s.EndedAt, s.EndReason = &ended, reason
		a.session(auditKindSessionEnd, s, at)
	}
}

func openPeerSessionsForIP(db *sql.DB, ip string) ([]auditPeerSession, error) {
	rows, err := db.Query(`SELECT session_id, pubkey, subject_key, replacement_key, display_name, owner,
		profile, authorizer_type, authorizer_name, metadata_json, started_ns
		FROM enrolled_peer_history WHERE peer_ip = ? AND ended_ns IS NULL`, ip)
	if err != nil {
		return nil, err
	}
	defer func() { _ = rows.Close() }()
	var out []auditPeerSession
	for rows.Next() {
		var (
			id, pub, subject                                  string
			repl, display, owner, profile, authT, authN, meta sql.NullString
			startedNS                                         int64
		)
		if err := rows.Scan(&id, &pub, &subject, &repl, &display, &owner, &profile, &authT, &authN, &meta, &startedNS); err != nil {
			return nil, err
		}
		p := enrolledPeer{
			PeerIP: ip, PubKeyHex: pub, SubjectKey: subject, ReplacementKey: repl.String,
			DisplayName: display.String, Owner: owner.String, Profile: profile.String,
			AuthorizerType: authT.String, AuthorizerName: authN.String, MetadataJSON: meta.String,
		}
		out = append(out, auditPeerSession{
			EventPeer: peerFromEnrolled(id, p),
			PeerIP:    ip,
			PublicKey: pub,
			StartedAt: time.Unix(0, startedNS).UTC(),
		})
	}
	return out, rows.Err()
}

// startAuditLog wires gateway.audit_log into the sink. A broken
// audit_log is fatal: an operator who asked for an audit trail must not
// run without one.
func startAuditLog(cfg *config.Gateway, sink *Sink) {
	block := cfg.AuditLog()
	if block == nil {
		return
	}
	a, err := newAuditLog(block)
	if err != nil {
		log.Fatalf("audit_log: %v", err)
	}
	sink.SetAudit(a)
	dest := block.Path
	if strings.TrimSpace(dest) == "-" {
		dest = "stdout"
	}
	log.Printf("audit_log: writing to %s (headers=%t bodies=%t)", dest, block.IncludeHeaders, block.IncludeBodies)
}
