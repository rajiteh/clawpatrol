import { useEffect, useState } from "react";
import { getPeerHistory, type PeerSession } from "../lib/api";
import { fmtDateTime } from "../lib/format";
import { peerLabel } from "../lib/peer";
import { Main } from "./Main";
import { PageTitle } from "./PageTitle";
import { Tag } from "./Tag";

type StateFilter = "" | "open" | "ended";

export function podLabel(s: PeerSession): string {
  const m = s.metadata ?? {};
  if (m.pod_namespace || m.pod_name) return `${m.pod_namespace ?? ""}/${m.pod_name ?? ""}`;
  return "";
}

export function PeerHistoryPage() {
  const [rows, setRows] = useState<PeerSession[] | null>(null);
  const [err, setErr] = useState<string | null>(null);
  const [q, setQ] = useState("");
  const [state, setState] = useState<StateFilter>("");

  useEffect(() => {
    const t = setTimeout(() => {
      getPeerHistory({ q: q.trim() || undefined, state: state || undefined, limit: 200 })
        .then((r) => {
          setRows(r);
          setErr(null);
        })
        .catch((e) => setErr(e.message ?? "load failed"));
    }, 200);
    return () => clearTimeout(t);
  }, [q, state]);

  return (
    <Main>
      <PageTitle
        trail={[{ label: "Devices", href: "#/devices" }, { label: "Peer history" }]}
        actions={
          <>
            <input
              value={q}
              onChange={(e) => setQ(e.target.value)}
              placeholder="Search name, pod, IP, owner"
              className="text-sm px-2 py-1 border-1.5 border-navy bg-canvas w-64"
            />
            <select
              value={state}
              onChange={(e) => setState(e.target.value as StateFilter)}
              className="text-sm px-2 py-1 border-1.5 border-navy bg-canvas"
            >
              <option value="">All</option>
              <option value="open">Open</option>
              <option value="ended">Ended</option>
            </select>
          </>
        }
      />
      <section className="bg-canvas border-1.5 border-navy overflow-hidden">
        <div className="overflow-x-auto">
          <table className="w-full text-xs">
            <thead>
              <tr className="text-left font-mono uppercase tracking-wider text-text-muted">
                {[
                  "Name",
                  "Namespace/Pod",
                  "Peer IP",
                  "Started",
                  "Ended",
                  "End reason",
                  "Requests",
                ].map((h) => (
                  <th key={h} className="px-3 py-2 font-semibold whitespace-nowrap">
                    {h}
                  </th>
                ))}
              </tr>
            </thead>
            <tbody>
              {(rows ?? []).map((s) => (
                <tr
                  key={s.session_id}
                  className="border-t border-canvas-muted hover:bg-canvas-muted"
                >
                  <td className="px-3 py-2">
                    <a
                      href={`#/peer-session/${encodeURIComponent(s.session_id)}`}
                      className="text-text underline underline-offset-2"
                    >
                      {peerLabel(s)}
                    </a>
                  </td>
                  <td className="px-3 py-2 font-mono text-text-muted">{podLabel(s)}</td>
                  <td className="px-3 py-2 font-mono">{s.peer_ip}</td>
                  <td className="px-3 py-2 tabular-nums whitespace-nowrap">
                    {fmtDateTime(s.started_at)}
                  </td>
                  <td className="px-3 py-2 tabular-nums whitespace-nowrap">
                    {s.ended_at ? fmtDateTime(s.ended_at) : <Tag tone="success">open</Tag>}
                  </td>
                  <td className="px-3 py-2">{s.end_reason ?? ""}</td>
                  <td className="px-3 py-2 tabular-nums">{s.request_count}</td>
                </tr>
              ))}
              {rows && rows.length === 0 && (
                <tr>
                  <td colSpan={7} className="px-3 py-6 text-center text-text-subtle">
                    No enrollment sessions found.
                  </td>
                </tr>
              )}
              {err && (
                <tr>
                  <td colSpan={7} className="px-3 py-6 text-center text-danger-600">
                    {err}
                  </td>
                </tr>
              )}
            </tbody>
          </table>
        </div>
      </section>
    </Main>
  );
}
