import { useEffect, useRef, type ReactNode } from "react";
import { CLASSES, CLASS_WORDS, percent } from "../domain";
import { Bar, Button, Failure, Heading, Tier } from "../parts/Bits";
import { Signals } from "../parts/Signals";
import type { MachineView } from "../types";
import type { Shade } from "../useShade";

function Fact({ name, children }: { name: string; children: ReactNode }) {
  return (
    <>
      <dt className="dim">{name}</dt>
      <dd className="num text-[0.9375rem] break-all">{children}</dd>
    </>
  );
}

interface Props {
  machine: MachineView;
  shade: Shade;
  onFork: (id: string) => void;
  onClose: () => void;
}

export function MachinePanel({ machine: m, shade, onFork, onClose }: Props) {
  const ref = useRef<HTMLDialogElement>(null);
  useEffect(() => {
    const dialog = ref.current;
    dialog?.showModal();
    return () => dialog?.close();
  }, []);

  return (
    <dialog
      ref={ref}
      className="panel surface-paper"
      aria-labelledby="panel-name"
      onClose={onClose}
      onClick={(e) => e.target === ref.current && onClose()}
    >
      <div className="space-y-10 p-6 sm:p-8">
        <header>
          {shade.error && (
            <div className="-mx-6 -mt-6 mb-6 sm:-mx-8 sm:-mt-8">
              <Failure text={shade.error} onDismiss={shade.dismissError} />
            </div>
          )}
          <div className="flex items-start justify-between gap-4">
            <h2 id="panel-name" className="display text-4xl break-words">
              {m.name}
            </h2>
            <Button onClick={onClose}>Close</Button>
          </div>
          <p className="mt-3 text-lg">
            <Tier tier={m.risk_tier} />
          </p>
          <div className="mt-5 flex flex-wrap gap-2">
            <Button disabled={shade.busy || m.active_case_id !== null} onClick={() => onFork(m.machine_id)}>
              Fork and verify
            </Button>
            <Button
              disabled={shade.busy}
              onClick={() => (m.is_contained ? shade.restore(m.machine_id) : shade.contain(m.machine_id))}
            >
              {m.is_contained ? "Restore original egress" : "Apply egress quarantine"}
            </Button>
          </div>
        </header>

        {m.scores && (
          <section>
            <Heading note={`Disagreement score between the two models: ${percent(m.scores.head_disagreement)}.`}>
              What it looks like
            </Heading>
            <table className="w-full text-left">
              <thead className="dim text-sm">
                <tr>
                  <th className="pb-2 font-normal">Class</th>
                  <th className="pb-2 text-right font-normal">Net</th>
                  <th className="pb-2 text-right font-normal">Host</th>
                  <th className="pb-2 text-right font-normal">Combined</th>
                </tr>
              </thead>
              <tbody>
                {CLASSES.map((cls, i) => (
                  <tr key={cls} className="rule-t">
                    <td className="py-2.5 pr-4">
                      {CLASS_WORDS[cls]}
                      <span className="mt-1.5 block">
                        <Bar value={m.scores!.p_fused[i]} abuse={cls !== "benign"} />
                      </span>
                    </td>
                    <td className="num dim w-16 text-right text-sm">{percent(m.scores!.p_net[i])}</td>
                    <td className="num dim w-16 text-right text-sm">{percent(m.scores!.p_host[i])}</td>
                    <td className="num w-22 text-right">{percent(m.scores!.p_fused[i])}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </section>
        )}

        <section>
          <Heading note="The three strongest signals in the latest window.">Why</Heading>
          <Signals items={m.top_attributions} />
        </section>

        <section>
          <Heading>Details</Heading>
          <dl className="rule-t grid grid-cols-[8.5rem_1fr] gap-x-4 gap-y-2 pt-3">
            <Fact name="Machine">{m.machine_id}</Fact>
            <Fact name="Worker">{m.worker}</Fact>
            <Fact name="Address">{m.guest_ip ?? "–"}</Fact>
            <Fact name="Source Point">{m.source_point_id ?? "–"}</Fact>
            {m.containment_diff && <Fact name="Egress change">{m.containment_diff}</Fact>}
            {m.forensic_point_id && <Fact name="Forensic Point">{m.forensic_point_id}</Fact>}
            {Object.entries(m.labels).map(([k, v]) => (
              <Fact key={k} name="Label">{`${k}=${v}`}</Fact>
            ))}
            <Fact name="Last window">{m.last_seen.replace("T", " ").slice(0, 19)} UTC</Fact>
          </dl>
        </section>
      </div>
    </dialog>
  );
}
