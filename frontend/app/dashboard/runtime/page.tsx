"use client";

import { useState } from "react";
import { Empty, ErrorNote, Loaded, PageHeader } from "@/components/ui";
import { api, useAction, useApi } from "@/lib/api";
import { plural, when } from "@/lib/format";
import { HOSTED } from "@/lib/hosted";
import type { AttackResult, Identity, RiskCard, RuntimePolicy } from "@/lib/types";

const VERDICTS: Record<string, string> = {
  allow: "Allowed",
  block: "Blocked",
  step_up: "Asked to verify",
};

const OUTCOMES = [
  ["allowed", "allowed", "bg-line"],
  ["stepped_up", "asked to verify", "bg-sun"],
  ["blocked", "blocked", "bg-ink"],
] as const;

function Simulation({ onDone }: { onDone: () => void }) {
  const [result, setResult] = useState<AttackResult & { attack: boolean }>();
  const { busy, error, run } = useAction();

  async function start(attack: boolean) {
    const path = HOSTED
      ? `/v1/demo/attack?scenario=${attack ? "attack" : "normal"}`
      : `/v1/attack-sim/run?scenario_id=${attack ? "fast_enumeration" : "normal_traffic"}`;
    const outcome = await run("simulate", () => api<AttackResult>(path, "POST"));
    if (outcome) setResult({ ...outcome, attack });
    onDone();
  }

  return (
    <section className="panel space-y-5 p-5">
      <div>
        <h2 className="heading text-xl">Replay an attack</h2>
        <p className="mt-1 max-w-[62ch] text-sm leading-relaxed text-soft">
          In the attack, an AI agent walks through other customers&apos; invoices as fast as it can. Compare it with a
          person who opens their own.
        </p>
      </div>
      <div className="flex flex-wrap gap-2">
        <button type="button" className="button button-primary" disabled={!!busy} onClick={() => start(true)}>
          Replay the attack
        </button>
        <button type="button" className="button" disabled={!!busy} onClick={() => start(false)}>
          Replay normal traffic
        </button>
      </div>
      {error && <ErrorNote>{error}</ErrorNote>}
      {result && (
        <div aria-live="polite" className="space-y-3">
          <div aria-hidden className="flex h-6 gap-0.5 overflow-hidden rounded">
            {OUTCOMES.map(([key, , tone]) => result[key] > 0 && <div key={key} className={tone} style={{ flexGrow: result[key] }} />)}
          </div>
          <ul className="flex flex-wrap gap-x-6 gap-y-1 text-sm">
            {OUTCOMES.map(([key, label, tone]) => (
              <li key={key} className="inline-flex items-center gap-2">
                <span aria-hidden className={`size-3 rounded-full ${tone}`} />
                <strong className="tabular-nums">{result[key]}</strong> {label}
              </li>
            ))}
          </ul>
          <p className="text-sm">
            {result.first_flagged_call === null
              ? `Zerra let all ${plural(result.total_calls, "request")} through.`
              : `Zerra stepped in at request ${result.first_flagged_call} of ${result.total_calls}.`}
          </p>
        </div>
      )}
    </section>
  );
}

function Identities({ items, onChange }: { items: Identity[]; onChange: () => void }) {
  const { busy, error, run } = useAction();
  return (
    <div className="space-y-3">
      {error && <ErrorNote>{error}</ErrorNote>}
      <div className="panel overflow-x-auto">
        <table className="table">
          <thead>
            <tr>
              <th>Name</th>
              <th>Type</th>
              <th>Trust</th>
              <th>Access</th>
              {!HOSTED && <th>Action</th>}
            </tr>
          </thead>
          <tbody>
            {items.map((item) => (
              <tr key={item.id}>
                <td className="font-semibold">{item.display_name ?? item.id}</td>
                <td>{item.type.replaceAll("_", " ")}</td>
                <td className="tabular-nums">{Math.round(item.trust_score)} of 100</td>
                <td>{item.is_revoked ? "Revoked" : "Active"}</td>
                {!HOSTED && (
                  <td>
                    <button
                      type="button"
                      className="button"
                      disabled={!!busy}
                      onClick={async () => {
                        const action = item.is_revoked ? "restore" : "revoke";
                        await run(item.id, () => api(`/v1/identities/${encodeURIComponent(item.id)}/${action}`, "POST"));
                        onChange();
                      }}
                    >
                      {item.is_revoked ? "Restore access" : "Revoke access"}
                    </button>
                  </td>
                )}
              </tr>
            ))}
          </tbody>
        </table>
      </div>
    </div>
  );
}

export default function RuntimePage() {
  const cards = useApi<RiskCard[]>("/v1/risk-cards");
  const identities = useApi<Identity[]>("/v1/identities");
  const policies = useApi<RuntimePolicy[]>("/v1/policies");

  return (
    <>
      <PageHeader title="Runtime protection">
        Your API can ask Zerra about each request before it answers. Zerra compares it with what that person or AI agent
        normally does, then allows it, asks for verification or blocks it.
      </PageHeader>
      <div className="space-y-12">
        <Simulation
          onDone={() => {
            cards.reload();
            identities.reload();
          }}
        />
        <section>
          <h2 className="heading mb-4 text-xl">Stopped requests</h2>
          <Loaded state={cards}>
            {(items) =>
              items.length ? (
                <ul className="panel divide-y divide-line">
                  {items.slice(0, 10).map((card) => (
                    <li key={card.id} className="space-y-1 px-5 py-4 text-sm leading-relaxed">
                      <p className="font-semibold">
                        {VERDICTS[card.verdict] ?? card.verdict}: {card.identity_id}
                      </p>
                      <p>{card.owasp_tag}</p>
                      <p className="break-words text-soft">{card.evidence}</p>
                      <p className="text-[13px] text-soft">{when(card.timestamp)}</p>
                    </li>
                  ))}
                </ul>
              ) : (
                <Empty title="Nothing has been stopped">Replay the attack to see how a blocked request looks.</Empty>
              )
            }
          </Loaded>
        </section>
        <section>
          <h2 className="heading mb-4 text-xl">People and agents</h2>
          <Loaded state={identities}>
            {(items) => <Identities items={items} onChange={identities.reload} />}
          </Loaded>
        </section>
        <section>
          <h2 className="heading mb-4 text-xl">Active rules</h2>
          <Loaded state={policies}>
            {(items) => (
              <ul className="panel divide-y divide-line">
                {items.map((policy) => (
                  <li key={policy.id} className="px-5 py-3 text-sm">
                    <strong className="block">{policy.name}</strong>
                    <span className="text-soft">{policy.description}</span>
                  </li>
                ))}
              </ul>
            )}
          </Loaded>
        </section>
      </div>
    </>
  );
}
