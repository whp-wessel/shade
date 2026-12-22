import { useEffect, useState, type ReactNode } from "react";
import {
  CLASS_WORDS,
  COPY_STATE,
  bytes,
  caseHeadline,
  caseLog,
  count,
  hasTraffic,
  percent,
  plural,
} from "../domain";
import { Bar, Button, Heading } from "../parts/Bits";
import { QuarantineScene } from "../parts/QuarantineScene";
import { Signals } from "../parts/Signals";
import type { MachineView, ShadowCase } from "../types";
import type { Shade } from "../useShade";

const VERDICT_WORDS: Record<ShadowCase["verdict"], string> = {
  PENDING: "Running",
  CONFIRMED_ABUSE: "Abuse",
  FALSE_POSITIVE_CLEARED: "Cleared",
  ABORTED: "Stopped",
};

/** Seconds from the trigger to completion, ticking while the case runs. */
function useElapsed(c: ShadowCase): number {
  const [now, setNow] = useState(() => Date.now());
  const running = c.completed_at === null;
  useEffect(() => {
    if (!running) return;
    const tick = setInterval(() => setNow(Date.now()), 50);
    return () => clearInterval(tick);
  }, [running]);
  const end = c.completed_at ? Date.parse(c.completed_at) : now;
  return Math.max(0, (end - Date.parse(c.triggered_at)) / 1000);
}

function Figure({ value, children }: { value: string; children: ReactNode }) {
  return (
    <div>
      <div className="display text-4xl tabular-nums sm:text-5xl">{value}</div>
      <div className="dim mt-2">{children}</div>
    </div>
  );
}

function Compare({ c, machine }: { c: ShadowCase; machine: MachineView | undefined }) {
  const rows = [
    {
      name: "CPU",
      values: [
        machine?.latest_features?.cpu_util_mean_10s,
        machine?.baseline_means?.cpu_util_mean_10s,
        c.shadow_cpu_mean,
      ],
    },
    {
      name: "Idle (HLT) exits",
      values: [
        machine?.latest_features?.kvm_hlt_ratio,
        machine?.baseline_means?.kvm_hlt_ratio,
        c.shadow_hlt_ratio,
      ],
    },
  ];
  const columns = ["Original", "Baseline", "Copy"];
  return (
    <div className="space-y-5">
      {rows.map((row) => (
        <div key={row.name} className="rule-t pt-3">
          <h3 className="mb-2 font-medium">{row.name}</h3>
          <dl className="space-y-1.5">
            {row.values.map((v, i) => (
              <div key={columns[i]} className="grid grid-cols-[5rem_1fr_3.75rem] items-center gap-3">
                <dt className="dim text-sm">{columns[i]}</dt>
                <dd className="contents">
                  <Bar value={v ?? 0} />
                  <span className="num text-right text-sm">{v == null ? "–" : percent(v, 1)}</span>
                </dd>
              </div>
            ))}
          </dl>
        </div>
      ))}
    </div>
  );
}

function CaseDetail({ c, shade, onOpen }: { c: ShadowCase; shade: Shade; onOpen: (id: string) => void }) {
  const elapsed = useElapsed(c);
  const machine = shade.machines.find((m) => m.machine_id === c.machine_id);
  const contained = machine?.is_contained ?? false;
  const headline = caseHeadline(c, contained);
  const abuse = c.verdict === "CONFIRMED_ABUSE";
  const pending = c.verdict === "PENDING";
  const sampling = pending ? "…" : "–";

  return (
    <article>
      <div className="flex flex-wrap items-end justify-between gap-x-10 gap-y-5">
        <div className="flex min-w-0 flex-1 basis-160 flex-wrap items-end gap-x-10 gap-y-4">
          <div
            className={`display text-7xl tabular-nums sm:text-[8.5rem] sm:leading-[0.86] ${abuse ? "text-abuse" : ""}`}
          >
            {elapsed.toFixed(2)}
            <span className="ml-2 text-3xl tracking-normal sm:text-5xl">s</span>
          </div>
          <div className="min-w-0 flex-1 basis-80">
            <h1 className="text-3xl font-medium tracking-tight" aria-live="polite">
              {headline}
            </h1>
            <p className="mt-1.5 text-lg">
              <button
                type="button"
                className="underline decoration-1 underline-offset-4 disabled:no-underline"
                onClick={() => onOpen(c.machine_id)}
                disabled={!machine}
              >
                {c.machine_name}
              </button>
            </p>
            <p className="dim mt-1 max-w-xl">{c.trigger_reason}</p>
          </div>
        </div>
        {contained ? (
          <Button disabled={shade.busy} onClick={() => shade.restore(c.machine_id)}>
            Restore original egress
          </Button>
        ) : (
          abuse && (
            <Button tone="abuse" disabled={shade.busy || !machine} onClick={() => shade.contain(c.machine_id)}>
              Apply egress quarantine
            </Button>
          )
        )}
      </div>

      <div className="mt-10 grid gap-8 min-[1300px]:grid-cols-[minmax(20rem,2fr)_3fr]">
        <ol className="text-lg">
          {caseLog(c, shade.audit).map((line) => (
            <li key={line.key} className="grid grid-cols-[6rem_1fr] gap-4 py-1.5">
              <span className="num dim text-right text-base leading-7">
                {line.at === null ? "" : line.approx ? `~${line.at.toFixed(1)} s` : `+${line.at.toFixed(2)} s`}
              </span>
              <span>{line.text}</span>
            </li>
          ))}
        </ol>
        <QuarantineScene
          copy={COPY_STATE[c.phase]}
          traffic={hasTraffic(c)}
          contained={contained}
          label={`${headline}. The original machine is on its host${contained ? " with egress closed" : ""}. ${
            COPY_STATE[c.phase] === "running" ? "Its copy is in quarantine." : "No copy is running."
          }`}
        />
      </div>

      <section className="rule-t mt-10 grid grid-cols-2 gap-x-6 gap-y-8 pt-6 sm:grid-cols-3 min-[1300px]:grid-cols-6" aria-label="Measurements in quarantine">
        <Figure value={c.shadow_cpu_mean === null ? sampling : percent(c.shadow_cpu_mean)}>CPU, in the copy</Figure>
        <Figure value={c.shadow_host_miner_prob == null ? sampling : percent(c.shadow_host_miner_prob, 1)}>
          miner score
        </Figure>
        <Figure value={count(c.sinkhole_tcp_handshakes ?? 0)}>
          connections answered{c.sinkhole_tcp_syns > 0 && `, ${plural(c.sinkhole_tcp_syns, "more SYN", "more SYNs")}`}
        </Figure>
        <Figure value={count(c.sinkhole_unique_ports)}>ports tried</Figure>
        <Figure value={bytes(c.sinkhole_bytes_attempted)}>trapped, never read</Figure>
        <Figure value={count(c.sinkhole_dns_queries)}>
          DNS lookups faked
        </Figure>
      </section>

      <div className="mt-12 grid gap-12 lg:grid-cols-2">
        <section>
          <Heading note="The three strongest signals when the case opened.">Why it was suspected</Heading>
          <Signals items={c.trigger_attributions} />
        </section>
        <section>
          <Heading note="The original and its baseline are live. The copy is its average in quarantine.">
            Original, baseline and copy
          </Heading>
          <Compare c={c} machine={machine} />
        </section>
      </div>

      <dl className="rule-t mt-12 grid gap-x-8 gap-y-2 pt-5 sm:grid-cols-[10rem_1fr]">
        {(
          [
            ["Finding", c.verdict_details],
            ["Egress change", machine?.containment_diff],
            ["Forensic Point", c.forensic_point_retained ? c.point_id : null],
            ["Case", c.case_id],
            ["Machine", c.machine_id],
          ] as const
        ).map(
          ([name, value]) =>
            value && (
              <div key={name} className="contents">
                <dt className="dim">{name}</dt>
                <dd className={`mb-2 break-words ${name === "Finding" ? "" : "num text-[0.9375rem]"}`}>{value}</dd>
              </div>
            ),
        )}
      </dl>
    </article>
  );
}

interface Props {
  shade: Shade;
  selected: string | null;
  onSelect: (id: string) => void;
  onOpen: (id: string) => void;
}

export function Cases({ shade, selected, onSelect, onOpen }: Props) {
  const { cases } = shade;
  const current = cases.find((c) => c.case_id === selected) ?? cases[0];

  if (!current) {
    return (
      <div className="max-w-2xl">
        <h1 className="display text-4xl sm:text-6xl">No cases yet.</h1>
        <p className="title mt-6">
          When a machine looks wrong, shade forks it and watches the copy in quarantine. That case opens here.
        </p>
        <p className="dim mt-3">To start one yourself, choose Fork on any machine in the fleet.</p>
      </div>
    );
  }

  return (
    <div className="grid gap-x-12 gap-y-8 min-[1100px]:grid-cols-[14rem_minmax(0,1fr)]">
      <nav aria-label="Cases" className="max-h-52 overflow-y-auto min-[1100px]:max-h-[80vh]">
        <ul>
          {cases.map((c) => {
            const active = c.case_id === current.case_id;
            return (
              <li key={c.case_id} className="rule-b">
                <button
                  type="button"
                  onClick={() => onSelect(c.case_id)}
                  aria-current={active ? "true" : undefined}
                  className={`w-full py-3 pr-2 text-left -outline-offset-2 ${active ? "" : "opacity-65 hover:opacity-100"}`}
                >
                  <span className={active ? "font-semibold" : ""}>{c.machine_name}</span>
                  <span className="mt-0.5 flex justify-between gap-3 text-sm">
                    <span>{c.suspected_class === "benign" ? "Looked benign" : CLASS_WORDS[c.suspected_class]}</span>
                    <span>{VERDICT_WORDS[c.verdict]}</span>
                  </span>
                </button>
              </li>
            );
          })}
        </ul>
      </nav>
      <CaseDetail key={current.case_id} c={current} shade={shade} onOpen={onOpen} />
    </div>
  );
}
