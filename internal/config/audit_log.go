package config

import (
	"fmt"
	"strings"

	"github.com/hashicorp/hcl/v2"
	"github.com/hashicorp/hcl/v2/hclwrite"
	"github.com/zclconf/go-cty/cty"
)

// AuditLogDefaultQueueSize is the default number of records buffered
// for export.
const AuditLogDefaultQueueSize = 8192

// AuditLogBlock is the body of the `audit_log { ... }` sub-block inside
// `gateway { ... }`. Presence of the block writes every persisted
// request event and every enrolled peer session start and end as JSON
// lines to a file or stdout, so a log collector can keep the audit
// trail after the gateway's own retention. Changes take effect on
// gateway restart.
type AuditLogBlock struct {
	// Path appends one JSON line per record to this file (created 0600).
	// "-" writes to stdout, for a log collector that reads container
	// output. Required. The gateway does not rotate or reopen the file;
	// rotate it with copytruncate.
	Path string `hcl:"path,optional"`

	// IncludeHeaders adds the captured request and response headers to
	// request records. Default false.
	IncludeHeaders bool `hcl:"include_headers,optional"`

	// IncludeBodies adds the captured request and response bodies to
	// request records. Bodies can hold secrets and personal data.
	// Default false.
	IncludeBodies bool `hcl:"include_bodies,optional"`

	// QueueSize bounds the records buffered for export. When the queue
	// is full, new records are dropped and counted, and request handling
	// does not wait. Default 8192.
	QueueSize int `hcl:"queue_size,optional"`
}

// AuditLog returns the audit_log block, or nil when it is absent.
func (g *Gateway) AuditLog() *AuditLogBlock {
	if g == nil || g.Settings == nil {
		return nil
	}
	return g.Settings.AuditLog
}

func validateAuditLog(a *AuditLogBlock) hcl.Diagnostics {
	if a == nil {
		return nil
	}
	bad := func(detail string) hcl.Diagnostics {
		return hcl.Diagnostics{{Severity: hcl.DiagError, Summary: "Invalid audit_log", Detail: detail}}
	}
	if strings.TrimSpace(a.Path) == "" {
		return bad(`audit_log needs path: a file path, or "-" for stdout.`)
	}
	if a.QueueSize < 0 {
		return bad(fmt.Sprintf("queue_size = %d: must be 0 (default) or positive.", a.QueueSize))
	}
	return nil
}

func emitAuditLogBlock(parent *hclwrite.Body, a *AuditLogBlock) {
	b := parent.AppendNewBlock("audit_log", nil).Body()
	if a.Path != "" {
		b.SetAttributeValue("path", cty.StringVal(a.Path))
	}
	if a.IncludeHeaders {
		b.SetAttributeValue("include_headers", cty.BoolVal(true))
	}
	if a.IncludeBodies {
		b.SetAttributeValue("include_bodies", cty.BoolVal(true))
	}
	if a.QueueSize != 0 {
		b.SetAttributeValue("queue_size", cty.NumberIntVal(int64(a.QueueSize)))
	}
}

func dumpAuditLog(a *AuditLogBlock) map[string]any {
	out := map[string]any{}
	if a.Path != "" {
		out["path"] = a.Path
	}
	if a.IncludeHeaders {
		out["include_headers"] = true
	}
	if a.IncludeBodies {
		out["include_bodies"] = true
	}
	if a.QueueSize != 0 {
		out["queue_size"] = a.QueueSize
	}
	return out
}
