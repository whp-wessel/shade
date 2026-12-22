import { useMemo, useState } from "react";
import { Button } from "../parts/Bits";
import type { AuditEntry } from "../types";
import type { Shade } from "../useShade";

function summary({ details }: AuditEntry): string {
  if (typeof details.reason === "string") return details.reason;
  return Object.entries(details)
    .filter(([, v]) => v !== null && v !== 0)
    .map(([k, v]) => `${k.replaceAll("_", " ")} ${typeof v === "object" ? JSON.stringify(v) : v}`)
    .join(", ");
}

const ACTIONS: Record<string, string> = {
  contain_egress: "Egress closed",
  restore_egress: "Egress restored",
  policy_updated: "Policy changed",
  shadow_verdict_confirmedabuse: "Verdict: abuse",
  shadow_verdict_falsepositivecleared: "Verdict: cleared",
  shadow_verdict_aborted: "Verdict: stopped",
  destroy_orphan_shadow: "Orphaned copy destroyed",
  watchdog_kill_shadow: "Copy destroyed by watchdog",
};
const words = (action: string) => ACTIONS[action] ?? action;

export function Audit({ shade, onOpen }: { shade: Shade; onOpen: (id: string) => void }) {
  const [filter, setFilter] = useState("");
  const { audit, machines } = shade;
  const names = useMemo(() => new Map(machines.map((m) => [m.machine_id, m.name])), [machines]);
  const q = filter.trim().toLowerCase();
  const shown = audit.filter((a) =>
    [a.action, words(a.action), a.actor, a.machine_id ?? "", names.get(a.machine_id ?? "") ?? ""].some((s) =>
      s.toLowerCase().includes(q),
    ),
  );

  return (
    <>
      <h1 className="display text-4xl sm:text-6xl">Every decision, on record.</h1>
      <div className="mt-8 flex flex-wrap items-end justify-between gap-4">
        <label className="block w-full max-w-md">
          <span className="dim text-sm">Filter by action, actor or machine</span>
          <input
            type="search"
            value={filter}
            onChange={(e) => setFilter(e.target.value)}
            className="mt-1 block w-full border-b-[1.5px] border-current bg-transparent py-1.5 text-lg"
          />
        </label>
        <Button onClick={shade.exportAudit} disabled={shade.busy}>
          Export incident JSON
        </Button>
      </div>
      {shown.length === 0 ? (
        <p className="title mt-12">{audit.length === 0 ? "Nothing recorded yet." : "No entries match that filter."}</p>
      ) : (
        <table className="records mt-8 w-full text-left">
          <thead className="dim text-sm">
            <tr>
              {["Time (UTC)", "Action", "By", "Machine", "Details"].map((h) => (
                <th key={h} className="py-2 pr-6 font-normal">
                  {h}
                </th>
              ))}
            </tr>
          </thead>
          <tbody>
            {shown.map((a) => (
              <tr key={a.id} className="rule-t align-baseline">
                <td data-label="Time (UTC)" className="num py-3 pr-6 text-sm whitespace-nowrap">
                  {a.timestamp.replace("T", " ").slice(0, 19)}
                </td>
                <td data-label="Action" className="py-3 pr-6 font-medium min-[1100px]:whitespace-nowrap" title={a.action}>
                  {words(a.action)}
                </td>
                <td data-label="By" className="num py-3 pr-6 text-sm">
                  {a.actor}
                </td>
                <td data-label="Machine" className="py-3 pr-6">
                  {a.machine_id && names.has(a.machine_id) ? (
                    <button
                      type="button"
                      onClick={() => onOpen(a.machine_id!)}
                      className="justify-self-start text-left whitespace-nowrap underline decoration-1 underline-offset-4"
                    >
                      {names.get(a.machine_id)}
                    </button>
                  ) : (
                    <span className="num text-sm break-all">{a.machine_id ?? "–"}</span>
                  )}
                </td>
                <td data-label="Details" className="py-3 text-sm">
                  <details className="max-w-xl min-w-0">
                    <summary className="line-clamp-2 cursor-pointer break-words">{summary(a)}</summary>
                    <pre className="mt-2 text-xs whitespace-pre-wrap break-words">
                      {JSON.stringify(a.details, null, 2)}
                    </pre>
                  </details>
                </td>
              </tr>
            ))}
          </tbody>
        </table>
      )}
    </>
  );
}
