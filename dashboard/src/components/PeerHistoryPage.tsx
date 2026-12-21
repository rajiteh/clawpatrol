import { useCallback, useEffect, useState } from "react";
import { getPeers, type Peer } from "../lib/api";
import { fmtDateTime } from "../lib/format";
import { peerLabel } from "../lib/peer";
import { Button } from "./Button";
import { Main } from "./Main";
import { PageTitle } from "./PageTitle";
import { Tag } from "./Tag";

type StateFilter = "" | "open" | "ended";

const PAGE = 100;

export function PeerHistoryPage() {
  const [rows, setRows] = useState<Peer[] | null>(null);
  const [next, setNext] = useState<string | undefined>();
  const [err, setErr] = useState<string | null>(null);
  const [loading, setLoading] = useState(false);
  const [q, setQ] = useState("");
  const [state, setState] = useState<StateFilter>("");

  useEffect(() => {
    let stale = false;
    const t = setTimeout(() => {
      getPeers({ q: q.trim() || undefined, state: state || undefined, limit: PAGE })
        .then((r) => {
          if (stale) return;
          setRows(r.peers);
          setNext(r.next);
          setErr(null);
        })
        .catch((e) => !stale && setErr(e.message ?? "load failed"));
    }, 200);
    return () => {
      stale = true;
      clearTimeout(t);
    };
  }, [q, state]);

  const more = useCallback(() => {
    if (!next) return;
    setLoading(true);
    getPeers({ q: q.trim() || undefined, state: state || undefined, limit: PAGE, before: next })
      .then((r) => {
        setRows((prev) => [...(prev ?? []), ...r.peers]);
        setNext(r.next);
        setErr(null);
      })
      .catch((e) => setErr(e.message ?? "load failed"))
      .finally(() => setLoading(false));
  }, [next, q, state]);

  return (
    <Main>
      <PageTitle
        trail={[{ label: "History" }]}
        actions={
          <>
            <input
              value={q}
              onChange={(e) => setQ(e.target.value)}
              placeholder="Search name, subject, IP, owner"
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
                  "Peer IP",
                  "First seen",
                  "Last seen / ended",
                  "Sessions",
                  "Last end reason",
                  "Requests",
                ].map((h) => (
                  <th key={h} className="px-3 py-2 font-semibold whitespace-nowrap">
                    {h}
                  </th>
                ))}
              </tr>
            </thead>
            <tbody>
              {(rows ?? []).map((p) => (
                <tr
                  key={p.subject_key || p.session_id}
                  className="border-t border-canvas-muted hover:bg-canvas-muted"
                >
                  <td className="px-3 py-2">
                    {p.subject_key ? (
                      <a
                        href={`#/peer/${encodeURIComponent(p.subject_key)}`}
                        className="text-text underline underline-offset-2"
                      >
                        {peerLabel(p)}
                      </a>
                    ) : (
                      peerLabel(p)
                    )}
                  </td>
                  <td className="px-3 py-2 font-mono">{(p.peer_ips ?? []).join(", ")}</td>
                  <td className="px-3 py-2 tabular-nums whitespace-nowrap">
                    {fmtDateTime(p.first_started_at)}
                  </td>
                  <td className="px-3 py-2 tabular-nums whitespace-nowrap">
                    {p.open || !p.ended_at ? (
                      <Tag tone="success">open</Tag>
                    ) : (
                      fmtDateTime(p.ended_at)
                    )}
                  </td>
                  <td className="px-3 py-2 tabular-nums">{p.session_count}</td>
                  <td className="px-3 py-2">{p.end_reason ?? ""}</td>
                  <td className="px-3 py-2 tabular-nums">{p.request_count}</td>
                </tr>
              ))}
              {rows && rows.length === 0 && (
                <tr>
                  <td colSpan={7} className="px-3 py-6 text-center text-text-subtle">
                    No peers found.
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
