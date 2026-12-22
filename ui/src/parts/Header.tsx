import { POLICIES, bytes, count } from "../domain";
import type { ClusterStatus } from "../types";
import type { Shade } from "../useShade";

export type View = "fleet" | "cases" | "audit";

const LINKS = {
  connecting: "Connecting",
  live: "Live",
  polling: "Polling every 5 s",
  offline: "Controller not reachable",
};

/** The privacy guarantee as measured. It says nothing until the controller has reported. */
function Privacy({ status }: { status: ClusterStatus }) {
  const p = status.privacy;
  const read = p.guest_ram_bytes_read + p.guest_disk_bytes_read + p.l7_payload_bytes_read;
  const broken = read > 0 || p.in_guest_exec_calls > 0;
  return (
    <>
      <strong className={`text-base font-semibold ${broken ? "bg-abuse text-ink px-2" : ""}`}>
        {bytes(read) === "0 B" ? "0 bytes" : bytes(read)} read from guests
      </strong>
      {(
        [
          ["Guest RAM", bytes(p.guest_ram_bytes_read)],
          ["Guest disk", bytes(p.guest_disk_bytes_read)],
          ["Payload", bytes(p.l7_payload_bytes_read)],
          ["Exec calls", count(p.in_guest_exec_calls)],
          ["Packet headers", count(p.l3_l4_headers_observed)],
          ["KVM exits", count(p.kvm_exits_counted)],
          ["Copies running", `${status.active_shadow_forks} of ${status.max_concurrent_shadows}`],
        ] as const
      ).map(([name, value]) => (
        <span key={name} className="whitespace-nowrap">
          <span className="dim">{name}</span> <span className="num">{value}</span>
        </span>
      ))}
    </>
  );
}

export function Header({ shade, view, onView }: { shade: Shade; view: View; onView: (v: View) => void }) {
  const { status, link } = shade;
  const tabs: [View, string, number][] = [
    ["fleet", "Fleet", shade.machines.length],
    ["cases", "Cases", shade.cases.length],
    ["audit", "Audit", shade.audit.length],
  ];
  return (
    <header>
      <div className="flex flex-wrap items-center gap-x-10 gap-y-4 px-5 pt-5 pb-4 sm:px-10">
        <span className="text-[2.5rem] leading-none font-bold tracking-[-0.05em]">shade</span>
        <nav aria-label="Main" className="flex gap-6 text-lg">
          {tabs.map(([id, name, n]) => (
            <button
              key={id}
              type="button"
              onClick={() => onView(id)}
              aria-current={view === id ? "page" : undefined}
              className={`border-b-[3px] pt-1 pb-0.5 ${
                view === id ? "border-current font-semibold" : "border-transparent hover:border-current/30"
              }`}
            >
              {name} <span className="num dim text-sm font-normal">{n}</span>
            </button>
          ))}
        </nav>
        <fieldset className="flex flex-wrap items-center gap-x-4 gap-y-2 min-[1000px]:ml-auto" disabled={!status || shade.busy}>
          <legend className="sr-only">Policy</legend>
          <span aria-hidden="true" className="dim text-sm">
            On suspicion
          </span>
          <div className="flex border-[1.5px] border-current">
            {POLICIES.map(({ mode, word, effect }) => {
              const active = status?.policy_mode === mode;
              return (
                <button
                  key={mode}
                  type="button"
                  aria-pressed={active}
                  title={`${mode}: ${effect}`}
                  onClick={() => shade.setPolicy(mode)}
                  className={`px-3 py-1.5 text-sm font-medium ${active ? "invert-surface" : "hover:bg-current/10"}`}
                >
                  {word}
                </button>
              );
            })}
          </div>
        </fieldset>
      </div>
      <div className="rule-t rule-b flex flex-wrap items-baseline gap-x-6 gap-y-1 px-5 py-2.5 text-sm sm:px-10">
        {status && <Privacy status={status} />}
        <span role="status" className="font-medium min-[1000px]:ml-auto">
          {LINKS[link]}
        </span>
      </div>
    </header>
  );
}
