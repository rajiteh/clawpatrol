import { useEffect, useState } from "react";
import { getPeer, type EventRecord, type Peer, type PeerSession } from "../lib/api";
import { fmtDateTime, statusColorClass } from "../lib/format";
import { peerLabel } from "../lib/peer";
import { Button } from "./Button";
import { CopyButton } from "./CopyButton";
import { Main } from "./Main";
import { PageTitle } from "./PageTitle";
import { Tag } from "./Tag";

const PAGE = 100;

function shortKey(k: string): string {
  return k.length > 16 ? `${k.slice(0, 8)}…${k.slice(-6)}` : k;
}

export function PeerPage({ subject }: { subject: string }) {
  const [peer, setPeer] = useState<Peer | null>(null);
  const [sessions, setSessions] = useState<PeerSession[]>([]);
  const [actions, setActions] = useState<EventRecord[]>([]);
  const [next, setNext] = useState<string | undefined>();
  const [err, setErr] = useState<string | null>(null);
  const [loading, setLoading] = useState(false);

  useEffect(() => {
    let stale = false;
    setPeer(null);
    setActions([]);
    setNext(undefined);
    setErr(null);
    getPeer(subject, { limit: PAGE })
      .then((r) => {
        if (stale) return;
        setPeer(r.peer);
        setSessions(r.sessions);
        setActions(r.actions);
        setNext(r.next);
      })
      .catch((e) => !stale && setErr(e.message ?? "load failed"));
    return () => {
      stale = true;
    };
  }, [subject]);

  const more = () => {
    if (!next) return;
    setLoading(true);
    getPeer(subject, { limit: PAGE, before: next })
      .then((r) => {
        setActions((prev) => [...prev, ...r.actions]);
        setNext(r.next);
      })
      .catch((e) => setErr(e.message ?? "load failed"))
      .finally(() => setLoading(false));
  };

  const trail = [
    { label: "History", href: "#/peers" },
    { label: peer ? peerLabel(peer) : subject },
  ];

  if (!peer) {
    return (
      <Main>
        <PageTitle trail={trail} />
        <div className="text-sm text-text-muted">{err ?? "Loading…"}</div>
      </Main>
    );
  }
  const rows: Array<[string, string | undefined]> = [
    ["Name", peerLabel(peer)],
    ["Subject", peer.subject_key],
    ["Owner", peer.owner],
    ["Profile", peer.profile],
    [
      "Authorizer",
      [peer.authorizer_type, peer.authorizer_name].filter(Boolean).join(" / ") || undefined,
    ],
    ["First seen", fmtDateTime(peer.first_started_at)],
    ["Last session start", fmtDateTime(peer.last_started_at)],
    ["Ended", !peer.open && peer.ended_at ? fmtDateTime(peer.ended_at) : undefined],
    ["Sessions", String(peer.session_count)],
    ["Requests", String(peer.request_count)],
    ...Object.entries(peer.metadata ?? {}).map(([k, v]): [string, string] => [k, v]),
  ];
  const th = "px-3 py-2 font-semibold whitespace-nowrap";
  return (
    <Main>
      <PageTitle trail={trail} />
      <section className="bg-canvas border-1.5 border-navy px-4 py-2">
        <table className="w-full text-xs font-mono">
          <tbody>
            <tr className="align-top">
              <td className="py-1 pr-4 font-semibold text-text whitespace-nowrap">Status</td>
              <td className="py-1">
                <Tag tone={peer.open ? "success" : "neutral"}>{peer.open ? "open" : "ended"}</Tag>
              </td>
            </tr>
            {rows
              .filter(([, v]) => v)
              .map(([k, v]) => (
                <tr key={k} className="align-top border-t border-canvas-muted">
                  <td className="py-1 pr-4 font-semibold text-text whitespace-nowrap">{k}</td>
                  <td className="py-1 text-text-muted break-all">{v}</td>
                </tr>
              ))}
          </tbody>
        </table>
      </section>

      <section className="bg-canvas border-1.5 border-navy overflow-hidden">
        <div className="px-4 py-2 font-mono text-xs uppercase tracking-wider text-navy font-bold border-b border-canvas-muted">
          Sessions
        </div>
        <div className="overflow-x-auto">
          <table className="w-full text-xs">
            <thead>
              <tr className="text-left font-mono uppercase tracking-wider text-text-muted">
                {["Started", "Ended", "End reason", "Peer IP", "Public key", "Requests"].map(
                  (h) => (
                    <th key={h} className={th}>
                      {h}
                    </th>
                  ),
                )}
              </tr>
            </thead>
            <tbody>
              {sessions.map((s) => (
                <tr key={s.session_id} className="border-t border-canvas-muted">
                  <td className="px-3 py-2 tabular-nums whitespace-nowrap">
                    {fmtDateTime(s.started_at)}
                  </td>
                  <td className="px-3 py-2 tabular-nums whitespace-nowrap">
                    {s.ended_at ? fmtDateTime(s.ended_at) : <Tag tone="success">open</Tag>}
                  </td>
                  <td className="px-3 py-2">{s.end_reason ?? ""}</td>
                  <td className="px-3 py-2 font-mono">{s.peer_ip}</td>
                  <td className="px-3 py-2 font-mono">
                    {s.public_key && (
                      <span className="inline-flex items-center gap-2">
                        <span title={s.public_key}>{shortKey(s.public_key)}</span>
                        <CopyButton label="public key" text={() => s.public_key ?? ""} />
                      </span>
                    )}
                  </td>
                  <td className="px-3 py-2 tabular-nums">{s.request_count}</td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      </section>

      <section className="bg-canvas border-1.5 border-navy overflow-hidden">
        <div className="px-4 py-2 font-mono text-xs uppercase tracking-wider text-navy font-bold border-b border-canvas-muted">
          Requests
        </div>
        {actions.length === 0 && (
          <div className="px-4 py-6 text-center text-xs text-text-subtle">No requests.</div>
        )}
        {actions.map((ev, i) => (
          <a
            key={ev.id ?? i}
            href={ev.id ? `#/request/${ev.id}` : undefined}
            className="px-4 py-2 flex items-center gap-3 min-w-0 border-b border-canvas-muted hover:bg-canvas-muted"
          >
            <span className="text-2xs tabular-nums text-text-subtle shrink-0">
              {fmtDateTime(ev.ts)}
            </span>
            <span className="font-mono text-2xs font-semibold text-text-muted shrink-0 w-20 truncate">
              {ev.method ?? ""}
            </span>
            <span className={"text-xs shrink-0 w-14 truncate " + statusColorClass(ev.status)}>
              {ev.status || "—"}
            </span>
            <span className="text-xs text-text truncate flex-1 min-w-0">
              <span className="text-text-muted">{ev.host}</span> {ev.path ?? ""}
            </span>
            <span className="text-2xs tabular-nums text-text-subtle shrink-0">{ev.ms}ms</span>
          </a>
        ))}
      </section>
      {err && <div className="text-xs text-danger-600">{err}</div>}
      {next && (
        <div>
          <Button variant="outline" size="sm" disabled={loading} onClick={more}>
            {loading ? "Loading…" : "Load more"}
          </Button>
        </div>
      )}
    </Main>
  );
}
