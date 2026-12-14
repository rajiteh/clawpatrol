/// <reference lib="deno.ns" />
import { brokerStatusLabel, sourceLabel, sourceStatus } from "./format";

function expect(got: string, want: string) {
  if (got !== want) throw new Error(`got ${JSON.stringify(got)}, want ${JSON.stringify(want)}`);
}

Deno.test("sourceLabel: broker source names the broker", () => {
  expect(
    sourceLabel({
      source: {
        kind: "broker",
        secret: "github-delegated",
        broker: { ref: "webhook_broker.agentcore" },
      },
    }),
    "Brokered by webhook_broker.agentcore",
  );
  expect(
    sourceLabel({ source: { kind: "kubernetes", secret: "gw/github" } }),
    "Kubernetes Secret gw/github",
  );
});

Deno.test("brokerStatusLabel: entries, missing slot and client error", () => {
  expect(brokerStatusLabel({ entries: 0 }), "0 grants cached");
  expect(
    brokerStatusLabel({ entries: 1, last_missing_slot: "value" }),
    "1 grant cached · missing slot value",
  );
  expect(
    brokerStatusLabel({ entries: 3, client_error: "bad ca_file" }),
    "broker client error: bad ca_file",
  );
  const counted = brokerStatusLabel({ entries: 2, entries_at: Date.UTC(2026, 0, 2) });
  if (!/^2 grants cached at \d\d:\d\d:\d\d\.\d\d\d$/.test(counted)) throw new Error(counted);
  const s = brokerStatusLabel({ entries: 2, last_result: { ok: Date.UTC(2026, 0, 2) } });
  if (!s.startsWith("2 grants cached · ok 2026-01-0")) throw new Error(s);
});

Deno.test("sourceStatus: broker source uses the broker status", () => {
  expect(
    sourceStatus({ source: { kind: "broker", broker: { entries: 0 } } }, true),
    "0 grants cached",
  );
});
