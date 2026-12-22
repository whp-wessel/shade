import type {
  AuditEntry,
  FeatureAttribution,
  MachineView,
  PolicyMode,
  RiskTier,
  ShadowCase,
  ThreatClass,
} from "./types";

export type Mark = "none" | "ring" | "disc" | "square" | "bar";

/** How each risk tier reads on screen. `rank` puts the machines that need a person first. */
export const TIERS: Record<RiskTier, { word: string; mark: Mark; rank: number }> = {
  RED: { word: "Likely abuse", mark: "disc", rank: 0 },
  AMBER: { word: "Suspicious", mark: "ring", rank: 1 },
  VERIFYING: { word: "Verifying", mark: "square", rank: 2 },
  CONTAINED: { word: "Contained", mark: "bar", rank: 3 },
  GREEN: { word: "Normal", mark: "none", rank: 4 },
};

/** Index order matches the probability arrays in `TwoHeadScores`. */
export const CLASSES: ThreatClass[] = [
  "benign",
  "cryptominer",
  "net_scanner",
  "c2_beacon",
  "data_exfil",
];

export const CLASS_WORDS: Record<ThreatClass, string> = {
  benign: "Benign",
  cryptominer: "Crypto miner",
  net_scanner: "Port scanner",
  c2_beacon: "C2 beacon",
  data_exfil: "Data exfiltration",
};

export const POLICIES: { mode: PolicyMode; word: string; effect: string }[] = [
  { mode: "observe", word: "Observe", effect: "Score and alert only" },
  { mode: "shadow_verify", word: "Verify", effect: "Test suspects in a quarantined copy" },
  { mode: "auto_contain", word: "Auto-contain", effect: "Verify, then close egress on confirmed abuse" },
];

const whole = (n: number) => Math.round(n).toLocaleString("en-US");

export function count(n: number): string {
  return whole(n);
}

export function percent(ratio: number, digits = 0): string {
  return `${(ratio * 100).toFixed(digits)}%`;
}

export function bytes(n: number): string {
  if (n >= 1024 * 1024) return `${(n / 1024 / 1024).toFixed(1)} MB`;
  if (n >= 1024) return `${whole(n / 1024)} KB`;
  return `${whole(n)} B`;
}

const plain = (n: number) =>
  Math.abs(n) >= 100 ? whole(n) : n.toFixed(Number.isInteger(n) ? 0 : 2);
const rate = (n: number) => `${n < 0 ? "-" : ""}${bytes(Math.abs(n))}/s`;
const ratio = (n: number) => percent(n, 1);

const FEATURES: Record<string, [label: string, format: (n: number) => string]> = {
  cpu_util_mean_10s: ["CPU, 10 s mean", ratio],
  cpu_util_stddev_10s: ["CPU variation, 10 s", ratio],
  cpu_util_mean_60s: ["CPU, 60 s mean", ratio],
  cpu_sustained_high_sec: ["Sustained high CPU, seconds", plain],
  kvm_exit_rate: ["KVM exits per second", plain],
  kvm_hlt_ratio: ["Idle (HLT) exits", ratio],
  kvm_io_exit_ratio: ["I/O exits", ratio],
  kvm_ept_violation_rate: ["EPT violations per second", plain],
  pmu_ipc: ["Instructions per cycle", plain],
  pmu_llc_miss_ratio: ["Cache misses (L2 on AMD Zen)", ratio],
  pmu_branch_miss_ratio: ["Branch misses", ratio],
  disk_write_bps: ["Disk writes", rate],
  disk_read_bps: ["Disk reads", rate],
  disk_write_read_ratio: ["Disk writes per read", plain],
  rss_growth_rate: ["Memory growth", rate],
  net_egress_bps: ["Egress", rate],
  net_ingress_bps: ["Ingress", rate],
  net_egress_ingress_ratio: ["Egress to ingress", plain],
  net_pps_egress: ["Packets out per second", plain],
  net_unique_dst_ips_10s: ["Destination IPs, 10 s", plain],
  net_unique_dst_ports_10s: ["Destination ports, 10 s", plain],
  net_syn_ack_ratio: ["SYNs per ACK", plain],
  net_rst_ratio: ["Resets per packet out", plain],
  net_pkt_size_mean_egress: ["Packet size out, mean", plain],
  net_pkt_size_stddev_egress: ["Packet size out, variation", plain],
  net_iat_cv_60s: ["Timing irregularity, 60 s", plain],
  net_dns_nxdomain_ratio: ["Failed DNS lookups", ratio],
  net_long_lived_low_bw_flows: ["Long quiet connections", plain],
};

export function featureLabel(name: string): string {
  return FEATURES[name]?.[0] ?? name;
}

export function featureValue(name: string, value: number): string {
  return (FEATURES[name]?.[1] ?? plain)(value);
}

export const signalKey = (a: FeatureAttribution) => `${a.head}:${a.feature}`;

export function byUrgency(a: MachineView, b: MachineView): number {
  return TIERS[a.risk_tier].rank - TIERS[b.risk_tier].rank || a.name.localeCompare(b.name);
}

const machines = (n: number) => `${n} machine${n === 1 ? "" : "s"}`;

/** The fleet in one or two sentences: what needs attention, then the rest. */
export function fleetSummary(all: MachineView[]): { lead: string; rest: string } {
  const n = (t: RiskTier) => all.filter((m) => m.risk_tier === t).length;
  const flagged = n("RED") + n("AMBER");
  const verifying = n("VERIFYING");
  const contained = n("CONTAINED");
  const normal = n("GREEN");
  const parts = [
    flagged && `${machines(flagged)} suspicious.`,
    verifying && `${verifying} being verified.`,
    contained && `${contained} contained.`,
  ].filter(Boolean);
  if (parts.length === 0) {
    return {
      lead: all.length === 1 ? "The machine looks normal." : `All ${all.length} machines look normal.`,
      rest: "",
    };
  }
  return {
    lead: parts.join(" "),
    rest: normal === 0 ? "" : `${normal} look${normal === 1 ? "s" : ""} normal.`,
  };
}

export type CopyState = "none" | "booting" | "running" | "gone";

/** Where the quarantined copy is in each phase of a case. */
export const COPY_STATE: Record<ShadowCase["phase"], CopyState> = {
  TRIGGERED: "none",
  CAPTURE_POINT: "none",
  BOOT_SHADOW: "booting",
  OBSERVE: "running",
  VERDICT: "running",
  CLEANUP: "running",
  COMPLETED: "gone",
  FAILED: "gone",
};

export function hasTraffic(c: ShadowCase): boolean {
  return (
    c.sinkhole_dns_queries +
      c.sinkhole_tcp_syns +
      (c.sinkhole_tcp_handshakes ?? 0) +
      c.sinkhole_bytes_attempted >
    0
  );
}

/** What the case is doing right now, as a headline. */
export function caseHeadline(c: ShadowCase, contained: boolean): string {
  if (c.phase === "FAILED" || c.verdict === "ABORTED") return "Stopped before a verdict";
  if (c.verdict === "FALSE_POSITIVE_CLEARED") return "Cleared";
  if (c.verdict === "CONFIRMED_ABUSE") {
    return contained ? "Abuse confirmed. Contained." : "Abuse confirmed";
  }
  switch (c.phase) {
    case "TRIGGERED":
      return "Suspicion raised";
    case "CAPTURE_POINT":
      return "Capturing a Point";
    case "BOOT_SHADOW":
      return "Booting the copy";
    default:
      return hasTraffic(c) ? "The sinkhole is answering it" : "Copy running in quarantine";
  }
}

/** `approx` marks a time worked out from durations, because the API has no timestamp for it. */
export interface LogLine {
  key: string;
  at: number | null;
  approx?: boolean;
  text: string;
}

export const plural = (n: number, one: string, many: string) => `${count(n)} ${n === 1 ? one : many}`;

/** The case as a log. A time appears only where the controller measured one or its durations give it. */
export function caseLog(c: ShadowCase, audit: AuditEntry[]): LogLine[] {
  const start = Date.parse(c.triggered_at);
  const since = (iso: string) => Math.max(0, (Date.parse(iso) - start) / 1000);
  const lines: LogLine[] = [
    {
      key: "trigger",
      at: 0,
      text:
        c.suspected_class === "benign"
          ? c.trigger_reason
          : `Suspicion: ${CLASS_WORDS[c.suspected_class]}, ${percent(c.trigger_confidence)}`,
    },
  ];
  if (c.capture_latency_ms === null) return withEnd();
  const captured = c.capture_latency_ms / 1000;
  lines.push({ key: "point", at: captured, text: "Point captured, memory included" });
  if (c.boot_latency_ms === null) return withEnd();
  const booted = captured + c.boot_latency_ms / 1000;
  lines.push({ key: "boot", at: booted, text: "Copy running in quarantine" });

  if (c.sinkhole_dns_queries > 0) {
    lines.push({
      key: "dns",
      at: null,
      text: `It made ${plural(c.sinkhole_dns_queries, "DNS lookup", "DNS lookups")}. The sinkhole answered.`,
    });
  }
  const connections = c.sinkhole_tcp_handshakes ?? 0;
  if (connections > 0) {
    // Ports also count refused attempts, so they can outnumber connections. Then the two do not belong in one sentence.
    const { sinkhole_unique_ports: tried } = c;
    const ports = tried > 1 && tried <= connections ? ` across ${count(tried)} ports` : "";
    lines.push({
      key: "tcp",
      at: null,
      text: `It opened ${plural(connections, "connection", "connections")}${ports}.`,
    });
  } else if (c.sinkhole_tcp_syns > 0) {
    lines.push({
      key: "syn",
      at: null,
      text: `It sent ${plural(c.sinkhole_tcp_syns, "connection request", "connection requests")}.`,
    });
  }
  if (c.sinkhole_bytes_attempted > 0) {
    lines.push({ key: "bytes", at: null, text: `${bytes(c.sinkhole_bytes_attempted)} trapped, none of it read.` });
  }
  if (c.verdict !== "PENDING" && c.verdict !== "ABORTED") {
    lines.push({
      key: "verdict",
      at: booted + (c.early_exit_sec ?? c.observe_duration_sec),
      approx: true,
      text: c.verdict === "CONFIRMED_ABUSE" ? "Verdict: abuse, confirmed" : "Verdict: cleared",
    });
  }
  return withEnd();

  function withEnd(): LogLine[] {
    if (c.completed_at) {
      lines.push({
        key: "end",
        at: since(c.completed_at),
        text: c.phase === "FAILED" ? (c.verdict_details ?? "Stopped before a verdict") : "Copy destroyed",
      });
    }
    const contained = audit.find((a) => a.case_id === c.case_id && a.action === "contain_egress");
    if (contained) {
      lines.push({
        key: "contained",
        at: since(contained.timestamp),
        text: "Real machine still running, egress closed",
      });
    }
    return lines;
  }
}
