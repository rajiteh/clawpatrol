import { useEffect, useState } from "react";
import { getPeerSession, type EventRecord, type PeerSession } from "../lib/api";
import { fmtDateTime, statusColorClass } from "../lib/format";
import { peerLabel } from "../lib/peer";
import { CopyButton } from "./CopyButton";
import { Main } from "./Main";
import { PageTitle } from "./PageTitle";
import { Tag } from "./Tag";

export function PeerSessionPage({ id }: { id: string }) {
  const [data, setData] = useState<{ session: PeerSession; actions: EventRecord[] } | null>(null);
  const [err, setErr] = useState<string | null>(null);

  useEffect(() => {
    getPeerSession(id)
      .then(setData)
      .catch((e) => setErr(e.message ?? "load failed"));
  }, [id]);

  const trail = [
    { label: "Devices", href: "#/devices" },
    { label: "Peer history", href: "#/peers" },
    { label: data ? peerLabel(data.session) : "Session" },
  ];

  if (err || !data) {
    return (
      <Main>
        <PageTitle trail={trail} />
        <div className="text-sm text-text-muted">{err ?? "Loading…"}</div>
      </Main>
    );
  }
  const s = data.session;
  const rows: Array<[string, string | undefined]> = [
    ["Name", peerLabel(s)],
    ["Subject", s.subject_key],
    ["Owner", s.owner],
    ["Profile", s.profile],
    ["Authorizer", [s.authorizer_type, s.authorizer_name].filter(Boolean).join(" / ") || undefined],
    ["Peer IP", s.peer_ip],
    ["Public key", s.public_key],
    ["Started", fmtDateTime(s.started_at)],
    ["Ended", s.ended_at ? fmtDateTime(s.ended_at) : undefined],
    ["End reason", s.end_reason],
    ["Requests", String(s.request_count)],
    ...Object.entries(s.metadata ?? {}).map(([k, v]): [string, string] => [k, v]),
  ];
  return (
    <Main>
      <PageTitle
        trail={trail}
        actions={<CopyButton label="session id" text={() => s.session_id} />}
      />
      <section className="bg-canvas border-1.5 border-navy px-4 py-2">
        <table className="w-full text-xs font-mono">
          <tbody>
            {rows
              .filter(([, v]) => v)
              .map(([k, v]) => (
                <tr key={k} className="align-top border-t border-canvas-muted first:border-t-0">
                  <td className="py-1 pr-4 font-semibold text-text whitespace-nowrap">{k}</td>
                  <td className="py-1 text-text-muted break-all">{v}</td>
                </tr>
              ))}
          </tbody>
        </table>
        {!s.ended_at && (
          <div className="pt-2">
            <Tag tone="success">open</Tag>
          </div>
        )}
      </section>
      <section className="bg-canvas border-1.5 border-navy overflow-hidden">
        {data.actions.length === 0 && (
          <div className="px-4 py-6 text-center text-xs text-text-subtle">No requests.</div>
        )}
        {data.actions.map((ev, i) => (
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
    </Main>
  );
}
