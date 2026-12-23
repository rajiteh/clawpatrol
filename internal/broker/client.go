// Package broker implements the gateway side of the grant contract v1:
// the grant client, contract types and the in-memory grant cache.
package broker

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"net/http"
	"net/url"
	"os"
	"regexp"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"
)

// Contract limits.
const (
	SchemaVersion = 1
	MaxBodyBytes  = 16 << 10
	MaxExtras     = 16

	maxMessageBytes = 256
	maxTTLSeconds   = 3600
	defaultTimeout  = 5 * time.Second
)

// Refusal codes.
const (
	CodeDenied       = "denied"
	CodeNotConnected = "not_connected"
	CodePeerGone     = "peer_gone"
)

var extrasKeyRe = regexp.MustCompile(`^[a-z0-9_]{1,63}$`)

// ErrUnavailable wraps every failure that is not a refusal.
var ErrUnavailable = errors.New("broker unavailable")

// Authorizer names the enrollment authorizer that admitted a peer.
type Authorizer struct {
	Type string `json:"type"`
	Name string `json:"name"`
}

// PeerIdentity is what enrollment recorded for a peer. The authorizer
// verified it at registration; the agent never supplies it. The
// Metadata keys depend on Authorizer.Type.
type PeerIdentity struct {
	Authorizer Authorizer        `json:"authorizer"`
	SubjectKey string            `json:"subject_key"`
	Profile    string            `json:"profile,omitempty"`
	Metadata   map[string]string `json:"metadata"`
}

// Request is sent with schema_version 1. Credential is context only.
type Request struct {
	Broker, Name string
	Peer         PeerIdentity
	Credential   string
}

type wireRequest struct {
	SchemaVersion int          `json:"schema_version"`
	Broker        string       `json:"broker"`
	Name          string       `json:"name"`
	PeerIdentity  PeerIdentity `json:"peer_identity"`
	Credential    string       `json:"credential,omitempty"`
}

// MarshalJSON encodes the request in the contract's wire form. A nil
// Metadata is sent as an empty object.
func (r Request) MarshalJSON() ([]byte, error) {
	peer := r.Peer
	if peer.Metadata == nil {
		peer.Metadata = map[string]string{}
	}
	return json.Marshal(wireRequest{SchemaVersion, r.Broker, r.Name, peer, r.Credential})
}

// Grant holds the values of one secret.
type Grant struct {
	Value   []byte            // nil when absent
	Extras  map[string]string // nil when absent
	TTL     time.Duration
	Subject string // audit only
	AuditID string // audit only
}

// Refusal is returned for denied, not_connected and peer_gone.
type Refusal struct{ Code, Message string }

func (r *Refusal) Error() string { return "broker refused (" + r.Code + ")" }

// statusError is an unavailable error that carries an HTTP status.
type statusError struct {
	status int
	msg    string
}

func (e *statusError) Error() string { return ErrUnavailable.Error() + ": " + e.msg }
func (e *statusError) Unwrap() error { return ErrUnavailable }

// HTTPStatus returns the HTTP status behind an unavailable error, or 0.
func HTTPStatus(err error) int {
	var se *statusError
	if errors.As(err, &se) {
		return se.status
	}
	return 0
}

func unavailable(format string, a ...any) error {
	return fmt.Errorf("%w: %s", ErrUnavailable, fmt.Sprintf(format, a...))
}

// ValidateURL checks that raw is an absolute https URL (http when
// allowInsecure) with a host and no user info, query or fragment.
func ValidateURL(raw string, allowInsecure bool) error {
	u, err := url.Parse(raw)
	if err != nil {
		return err
	}
	schemeOK := u.Scheme == "https" || (allowInsecure && u.Scheme == "http")
	if !schemeOK || u.Hostname() == "" || u.Opaque != "" {
		if allowInsecure {
			return errors.New("URL must be an absolute HTTPS or HTTP URL")
		}
		return errors.New("URL must be an absolute HTTPS URL. Set allow_insecure = true to use http in tests")
	}
	if u.User != nil || u.RawQuery != "" || u.Fragment != "" {
		return errors.New("URL must not contain user info, a query, or a fragment")
	}
	return nil
}

// ClientConfig configures a Client.
type ClientConfig struct {
	URL           string
	TokenFile     string
	CAFile        string        // optional PEM, appended to the system pool
	AllowInsecure bool          // allows http:// (tests only)
	Timeout       time.Duration // whole call; default 5s
}

// Client calls a broker's grant endpoint.
type Client struct {
	url       string
	tokenFile string
	hc        *http.Client
}

// CloseIdleConnections closes the client's idle connections. The
// gateway calls it when a reload replaces the client.
func (c *Client) CloseIdleConnections() { c.hc.CloseIdleConnections() }

// NewClient validates the config and loads the CA file once.
func NewClient(cfg ClientConfig) (*Client, error) {
	if err := ValidateURL(cfg.URL, cfg.AllowInsecure); err != nil {
		return nil, err
	}
	if cfg.TokenFile == "" {
		return nil, errors.New("token file is required")
	}
	timeout := cfg.Timeout
	if timeout <= 0 {
		timeout = defaultTimeout
	}
	pool, err := x509.SystemCertPool()
	if err != nil || pool == nil {
		pool = x509.NewCertPool()
	}
	if cfg.CAFile != "" {
		pem, err := os.ReadFile(cfg.CAFile)
		if err != nil {
			return nil, fmt.Errorf("read ca file: %w", err)
		}
		if !pool.AppendCertsFromPEM(pem) {
			return nil, errors.New("ca file has no valid PEM certificate")
		}
	}
	tr := &http.Transport{
		Proxy:               nil,
		TLSClientConfig:     &tls.Config{MinVersion: tls.VersionTLS12, RootCAs: pool},
		TLSHandshakeTimeout: timeout,
		MaxIdleConnsPerHost: 4,
		IdleConnTimeout:     60 * time.Second,
	}
	return &Client{
		url:       cfg.URL,
		tokenFile: cfg.TokenFile,
		hc: &http.Client{
			Transport: tr,
			Timeout:   timeout,
			CheckRedirect: func(*http.Request, []*http.Request) error {
				return http.ErrUseLastResponse
			},
		},
	}, nil
}

func (c *Client) token() (string, error) {
	b, err := os.ReadFile(c.tokenFile)
	if err != nil {
		// The error text holds the path; give a fixed reason instead.
		switch {
		case errors.Is(err, fs.ErrNotExist):
			return "", unavailable("token file does not exist")
		case errors.Is(err, fs.ErrPermission):
			return "", unavailable("token file is not readable")
		default:
			return "", unavailable("cannot read token file")
		}
	}
	t := strings.TrimSpace(string(b))
	if t == "" {
		return "", unavailable("token file is empty")
	}
	return t, nil
}

// Grant asks the broker for the values of r. It returns a *Refusal for a
// refusal and an error wrapping ErrUnavailable for every other failure.
func (c *Client) Grant(ctx context.Context, r Request, requestID string) (Grant, error) {
	tok, err := c.token()
	if err != nil {
		return Grant{}, err
	}
	body, err := json.Marshal(r)
	if err != nil {
		return Grant{}, unavailable("encode request")
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, c.url, bytes.NewReader(body))
	if err != nil {
		return Grant{}, unavailable("build request")
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Accept", "application/json")
	req.Header.Set("Authorization", "Bearer "+tok)
	if requestID != "" {
		req.Header.Set("X-Request-Id", requestID)
	}
	resp, err := c.hc.Do(req)
	if err != nil {
		var ue *url.Error
		if errors.As(err, &ue) {
			err = ue.Err
		}
		return Grant{}, unavailable("request failed: %v", err)
	}
	defer func() { _ = resp.Body.Close() }()
	data, err := io.ReadAll(io.LimitReader(resp.Body, MaxBodyBytes+1))
	if err != nil {
		return Grant{}, unavailable("read body: %v", err)
	}
	switch resp.StatusCode {
	case http.StatusOK:
		if len(data) > MaxBodyBytes {
			return Grant{}, unavailable("body over %d bytes", MaxBodyBytes)
		}
		return decodeGrant(data, r)
	case http.StatusForbidden:
		if len(data) > MaxBodyBytes {
			return Grant{}, unavailable("body over %d bytes", MaxBodyBytes)
		}
		return Grant{}, decodeRefusal(data)
	default:
		return Grant{}, &statusError{resp.StatusCode, fmt.Sprintf("status %d", resp.StatusCode)}
	}
}

type wireGrant struct {
	SchemaVersion *int               `json:"schema_version"`
	Name          string             `json:"name"`
	SubjectKey    string             `json:"subject_key"`
	Value         *string            `json:"value"`
	Extras        map[string]*string `json:"extras"`
	TTLSeconds    *int64             `json:"ttl_seconds"`
	Subject       string             `json:"subject"`
	AuditID       string             `json:"audit_id"`
}

func decodeGrant(data []byte, r Request) (Grant, error) {
	var w wireGrant
	if err := json.Unmarshal(data, &w); err != nil {
		return Grant{}, unavailable("malformed body")
	}
	if w.SchemaVersion == nil || *w.SchemaVersion != SchemaVersion {
		if w.SchemaVersion != nil {
			return Grant{}, unavailable("schema_version %d", *w.SchemaVersion)
		}
		return Grant{}, unavailable("schema_version missing")
	}
	if w.Name != r.Name || w.SubjectKey != r.Peer.SubjectKey {
		return Grant{}, unavailable("echo mismatch")
	}
	if w.Value == nil && len(w.Extras) == 0 {
		return Grant{}, unavailable("no value and no extras")
	}
	g := Grant{Subject: w.Subject, AuditID: w.AuditID}
	if w.Value != nil {
		if *w.Value == "" {
			return Grant{}, unavailable("empty value")
		}
		g.Value = []byte(*w.Value)
	}
	if len(w.Extras) > 0 {
		if len(w.Extras) > MaxExtras {
			return Grant{}, unavailable("too many extras")
		}
		g.Extras = make(map[string]string, len(w.Extras))
		for k, v := range w.Extras {
			if !extrasKeyRe.MatchString(k) {
				return Grant{}, unavailable("invalid extras key")
			}
			if v == nil || *v == "" {
				return Grant{}, unavailable("empty extras value for key %q", k)
			}
			g.Extras[k] = *v
		}
	}
	if w.TTLSeconds == nil || *w.TTLSeconds < 1 || *w.TTLSeconds > maxTTLSeconds {
		return Grant{}, unavailable("ttl_seconds out of range")
	}
	g.TTL = time.Duration(*w.TTLSeconds) * time.Second
	return g, nil
}

func decodeRefusal(data []byte) error {
	var w struct {
		SchemaVersion *int   `json:"schema_version"`
		Error         string `json:"error"`
		Message       string `json:"message"`
	}
	if err := json.Unmarshal(data, &w); err != nil {
		return unavailable("malformed refusal")
	}
	if w.SchemaVersion == nil || *w.SchemaVersion != SchemaVersion {
		return unavailable("refusal schema_version not %d", SchemaVersion)
	}
	code := w.Error
	switch code {
	case CodeDenied, CodeNotConnected, CodePeerGone:
	default:
		code = CodeDenied
	}
	msg := cleanMessage(w.Message)
	if msg == "" {
		msg = code
	}
	return &Refusal{Code: code, Message: msg}
}

// cleanMessage keeps the first line without control characters and at
// most 256 bytes on a UTF-8 boundary.
func cleanMessage(s string) string {
	if i := strings.IndexAny(s, "\r\n"); i >= 0 {
		s = s[:i]
	}
	s = strings.TrimSpace(strings.Map(func(r rune) rune {
		if unicode.IsControl(r) {
			return -1
		}
		return r
	}, s))
	if len(s) > maxMessageBytes {
		s = s[:maxMessageBytes]
		for len(s) > 0 && !utf8.ValidString(s) {
			s = s[:len(s)-1]
		}
	}
	return s
}
