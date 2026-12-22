import { useMemo } from "react";
import { byUrgency, bytes, featureLabel, featureValue, fleetSummary, percent } from "../domain";
import { Bar, Button, ClassName, Sparkline, Tier } from "../parts/Bits";
import type { MachineView } from "../types";
import type { Shade } from "../useShade";

const DRIFT_SHOWN = 0.35;

function groupByPoint(machines: MachineView[]): [string | null, MachineView[]][] {
  const groups = new Map<string | null, MachineView[]>();
  for (const m of [...machines].sort(byUrgency)) {
    groups.set(m.source_point_id, [...(groups.get(m.source_point_id) ?? []), m]);
  }
  return [...groups];
}

function Head({ name, abuse }: { name: string; abuse: number }) {
  return (
    <div className="grid grid-cols-[2.5rem_4rem_2.75rem] items-center gap-2 text-sm">
      <span className="dim">{name}</span>
      <Bar value={abuse} abuse />
      <span className="num text-right">{percent(abuse)}</span>
    </div>
  );
}

interface Props {
  shade: Shade;
  onOpen: (id: string) => void;
  onFork: (id: string) => void;
}

export function Fleet({ shade, onOpen, onFork }: Props) {
  const { machines, busy } = shade;
  const groups = useMemo(() => groupByPoint(machines), [machines]);

  if (machines.length === 0) {
    return (
      <div className="max-w-2xl">
        <h1 className="display text-4xl sm:text-6xl">No machines yet.</h1>
        <p className="title mt-6">
          They appear here after the first telemetry window from <code>shade-agent</code>.
        </p>
        <p className="dim mt-3">
          For the demo fleet, run <code>bash demo/run-demo.sh</code>.
        </p>
      </div>
    );
  }

  const { lead, rest } = fleetSummary(machines);
  return (
    <>
      <h1 className="display text-4xl sm:text-6xl">
        {lead} {rest && <span className="dim">{rest}</span>}
      </h1>
      {groups.map(([point, list]) => (
        <section key={point ?? "standalone"} className="mt-10" aria-label={point ?? "Standalone machines"}>
          <div className="mb-2 flex items-baseline justify-between gap-4">
            <h2 className="title">
              {point ? (
                <>
                  From Point <code className="text-lg break-all">{point}</code>
                </>
              ) : (
                "Standalone machines"
              )}
            </h2>
            <span className="num dim">{list.length}</span>
          </div>
          <table className="records w-full text-left">
            <thead className="dim text-sm">
              <tr>
                {["Machine", "State", "Looks like", "Abuse score", "CPU", "Egress", "Strongest signal"].map((h) => (
                  <th key={h} className="py-2 pr-5 font-normal">
                    {h}
                  </th>
                ))}
                <th className="py-2">
                  <span className="sr-only">Actions</span>
                </th>
              </tr>
            </thead>
            <tbody>
              {list.map((m) => {
                const top = m.top_attributions[0];
                return (
                  <tr key={m.machine_id} className="rule-t align-middle">
                    <td data-label="" className="py-3 pr-5">
                      <button
                        type="button"
                        onClick={() => onOpen(m.machine_id)}
                        className="text-left text-lg font-semibold underline decoration-transparent underline-offset-4 hover:decoration-current"
                      >
                        {m.name}
                      </button>
                      <div className="num dim text-[0.8125rem]">
                        <span className="break-all">{m.machine_id}</span>{" "}
                        <span className="whitespace-nowrap">{m.guest_ip}</span>
                      </div>
                    </td>
                    <td data-label="State" className="py-3 pr-5 whitespace-nowrap">
                      <Tier tier={m.risk_tier} />
                    </td>
                    <td data-label="Looks like" className="py-3 pr-5">
                      <div>
                        <span className="whitespace-nowrap">
                          <ClassName value={m.predicted_class} />{" "}
                          <span className="num dim text-sm">{percent(m.confidence)}</span>
                        </span>
                        {m.scores && m.scores.template_drift_score > DRIFT_SHOWN && (
                          <div className="dim text-sm" title="Distance from its baseline">
                            Drift {percent(m.scores.template_drift_score)}
                          </div>
                        )}
                      </div>
                    </td>
                    <td data-label="Abuse score" className="py-3 pr-5">
                      {m.scores ? (
                        <div>
                          <Head name="Net" abuse={1 - m.scores.p_net[0]} />
                          <Head name="Host" abuse={1 - m.scores.p_host[0]} />
                        </div>
                      ) : (
                        "–"
                      )}
                    </td>
                    <td data-label="CPU" className="py-3 pr-5">
                      <div className="flex items-center gap-3">
                        <Sparkline data={m.cpu_sparkline} label={`CPU history of ${m.name}`} />
                        <span className="num w-10 text-right text-sm">
                          {m.latest_features ? percent(m.latest_features.cpu_util_mean_10s) : "–"}
                        </span>
                      </div>
                    </td>
                    <td data-label="Egress" className="py-3 pr-5">
                      <div className="flex items-center gap-3">
                        <Sparkline data={m.net_sparkline} label={`Egress history of ${m.name}`} />
                        <span className="num w-20 text-right text-sm">
                          {m.latest_features ? `${bytes(m.latest_features.net_egress_bps)}/s` : "–"}
                        </span>
                      </div>
                    </td>
                    <td data-label="Strongest signal" className="py-3 pr-5 text-sm">
                      {top ? (
                        <div title={top.feature}>
                          {featureLabel(top.feature)}
                          <span className="num dim block">{featureValue(top.feature, top.value)}</span>
                        </div>
                      ) : (
                        "–"
                      )}
                    </td>
                    <td data-label="" className="py-3">
                      <div className="flex gap-2 max-[1099px]:pt-2 min-[1100px]:justify-end">
                        <Button
                          onClick={() => onFork(m.machine_id)}
                          disabled={busy || m.active_case_id !== null}
                          aria-label={`Fork ${m.name}`}
                        >
                          Fork
                        </Button>
                        <Button
                          onClick={() => (m.is_contained ? shade.restore(m.machine_id) : shade.contain(m.machine_id))}
                          disabled={busy}
                          className="min-w-20"
                          aria-label={`${m.is_contained ? "Restore egress of" : "Contain"} ${m.name}`}
                        >
                          {m.is_contained ? "Restore" : "Contain"}
                        </Button>
                      </div>
                    </td>
                  </tr>
                );
              })}
            </tbody>
          </table>
        </section>
      ))}
    </>
  );
}
