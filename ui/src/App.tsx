import { useEffect, useMemo, useState } from "react";
import {
  Activity,
  AlertTriangle,
  CheckCircle2,
  Cpu,
  Download,
  Eye,
  GitFork,
  Lock,
  Radio,
  RotateCcw,
  Server,
  Shield,
  ShieldAlert,
  ShieldCheck,
  Terminal,
  X,
} from "lucide-react";
import type {
  AuditEntry,
  ClusterStatus,
  MachineView,
  PolicyMode,
  RiskTier,
  ShadowCase,
} from "./types";

const CLASSES = ["benign", "cryptominer", "net_scanner", "c2_beacon", "data_exfil"] as const;

function Sparkline({ data, color }: { data: number[]; color: string }) {
  if (!data || data.length < 2) {
    return <span className="text-xs text-slate-600 font-mono">—</span>;
  }
  const w = 78;
  const h = 22;
  const max = Math.max(...data, 1);
  const min = Math.min(...data, 0);
  const range = Math.max(max - min, 1);
  const pts = data
    .map((v, i) => {
      const x = (i / (data.length - 1)) * w;
      const y = h - ((v - min) / range) * (h - 4) - 2;
      return `${x.toFixed(1)},${y.toFixed(1)}`;
    })
    .join(" ");
  return (
    <svg width={w} height={h} className="overflow-visible">
      <polyline fill="none" stroke={color} strokeWidth="1.75" points={pts} />
    </svg>
  );
}

function tierBadge(tier: RiskTier) {
  switch (tier) {
    case "GREEN":
      return "bg-emerald-500/15 text-emerald-300 border-emerald-500/30";
    case "AMBER":
      return "bg-amber-500/15 text-amber-300 border-amber-500/40";
    case "VERIFYING":
      return "bg-cyan-500/15 text-cyan-300 border-cyan-500/40 animate-pulse";
    case "RED":
      return "bg-rose-500/15 text-rose-300 border-rose-500/40";
    case "CONTAINED":
      return "bg-violet-500/15 text-violet-300 border-violet-500/40";
  }
}

function formatNum(n: number): string {
  if (n >= 1_000_000) return `${(n / 1_000_000).toFixed(2)}M`;
  if (n >= 1_000) return `${(n / 1_000).toFixed(1)}k`;
  return n.toFixed(n % 1 === 0 ? 0 : 2);
}

export default function App() {
  const [tab, setTab] = useState<"fleet" | "theater" | "audit">("fleet");
  const [status, setStatus] = useState<ClusterStatus | null>(null);
  const [machines, setMachines] = useState<MachineView[]>([]);
  const [cases, setCases] = useState<ShadowCase[]>([]);
  const [audit, setAudit] = useState<AuditEntry[]>([]);
  const [selectedVmId, setSelectedVmId] = useState<string | null>(null);
  const [selectedCaseId, setSelectedCaseId] = useState<string | null>(null);
  const [sseConnected, setSseConnected] = useState(false);
  const [busyAction, setBusyAction] = useState<string | null>(null);
  const [auditFilter, setAuditFilter] = useState("");
  const [apiToken, setApiToken] = useState<string>(
    () => sessionStorage.getItem("shade_api_key") ?? ""
  );
  const [authRequired, setAuthRequired] = useState(false);
  const [tokenInput, setTokenInput] = useState("");

  function authHeaders(extra?: Record<string, string>): Record<string, string> {
    const h: Record<string, string> = { ...(extra ?? {}) };
    if (apiToken) h["Authorization"] = `Bearer ${apiToken}`;
    return h;
  }

  async function refreshAll() {
    try {
      const headers = authHeaders();
      const [stR, mR, cR, aR] = await Promise.all([
        fetch("/api/v1/status", { headers }),
        fetch("/api/v1/machines", { headers }),
        fetch("/api/v1/cases", { headers }),
        fetch("/api/v1/audit", { headers }),
      ]);
      if (stR.status === 401 || mR.status === 401) {
        setAuthRequired(true);
        return;
      }
      setAuthRequired(false);
      if (stR.ok) setStatus(await stR.json());
      if (mR.ok) setMachines(await mR.json());
      if (cR.ok) setCases(await cR.json());
      if (aR.ok) setAudit(await aR.json());
    } catch {
      // ignore transient network errors
    }
  }

  useEffect(() => {
    refreshAll();
    const poll = setInterval(refreshAll, 5000);
    const streamUrl = apiToken
      ? `/api/v1/stream?token=${encodeURIComponent(apiToken)}`
      : "/api/v1/stream";
    const es = new EventSource(streamUrl);
    es.onopen = () => setSseConnected(true);
    es.onerror = () => setSseConnected(false);
    es.onmessage = (ev) => {
      try {
        const msg = JSON.parse(ev.data);
        if (msg.event === "status") {
          setStatus(msg.data);
        } else if (msg.event === "machine_updated") {
          const mv: MachineView = msg.data;
          setMachines((prev) => {
            const next = prev.filter((x) => x.machine_id !== mv.machine_id);
            next.push(mv);
            next.sort((a, b) => a.name.localeCompare(b.name));
            return next;
          });
        } else if (msg.event === "case_updated") {
          const sc: ShadowCase = msg.data;
          setCases((prev) => {
            const next = prev.filter((x) => x.case_id !== sc.case_id);
            return [sc, ...next];
          });
        } else if (msg.event === "audit") {
          setAudit((prev) => [msg.data, ...prev].slice(0, 200));
        }
      } catch {
        // ignore keepalive pings
      }
    };
    return () => {
      clearInterval(poll);
      es.close();
    };
  }, [apiToken]);

  const groupedMachines = useMemo(() => {
    const groups: Record<string, MachineView[]> = {};
    for (const m of machines) {
      const key = m.source_point_id ? `Template Point: ${m.source_point_id}` : "Standalone MicroVMs";
      if (!groups[key]) groups[key] = [];
      groups[key].push(m);
    }
    return Object.entries(groups);
  }, [machines]);

  const selectedVm = useMemo(
    () => machines.find((m) => m.machine_id === selectedVmId) ?? null,
    [machines, selectedVmId]
  );

  const activeCase = useMemo(() => {
    if (selectedCaseId) {
      const found = cases.find((c) => c.case_id === selectedCaseId);
      if (found) return found;
    }
    return cases[0] ?? null;
  }, [cases, selectedCaseId]);

  const activeCaseOrigVm = useMemo(
    () => (activeCase ? machines.find((m) => m.machine_id === activeCase.machine_id) ?? null : null),
    [activeCase, machines]
  );

  async function setPolicyMode(mode: PolicyMode) {
    setBusyAction(`policy-${mode}`);
    try {
      const res = await fetch("/api/v1/policy", {
        method: "PUT",
        headers: authHeaders({ "Content-Type": "application/json" }),
        body: JSON.stringify({ mode }),
      });
      if (res.ok) setStatus(await res.json());
    } finally {
      setBusyAction(null);
    }
  }

  async function triggerFork(id: string) {
    setBusyAction(`fork-${id}`);
    try {
      const res = await fetch(`/api/v1/machines/${id}/fork`, {
        method: "POST",
        headers: authHeaders(),
      });
      if (res.ok) {
        const data = await res.json();
        setSelectedCaseId(data.case_id);
        setTab("theater");
      }
      await refreshAll();
    } finally {
      setBusyAction(null);
    }
  }

  async function containVm(id: string) {
    setBusyAction(`contain-${id}`);
    try {
      await fetch(`/api/v1/machines/${id}/contain`, {
        method: "POST",
        headers: authHeaders({ "Content-Type": "application/json" }),
        body: JSON.stringify({ reason: "Operator UI egress quarantine" }),
      });
      await refreshAll();
    } finally {
      setBusyAction(null);
    }
  }

  async function restoreVm(id: string) {
    setBusyAction(`restore-${id}`);
    try {
      await fetch(`/api/v1/machines/${id}/restore`, {
        method: "POST",
        headers: authHeaders(),
      });
      await refreshAll();
    } finally {
      setBusyAction(null);
    }
  }

  async function exportAuditJson() {
    const res = await fetch("/api/v1/audit/export", { headers: authHeaders() });
    if (!res.ok) return;
    const blob = await res.blob();
    const url = URL.createObjectURL(blob);
    const a = document.createElement("a");
    a.href = url;
    a.download = `shade-incident-bundle-${new Date().toISOString().slice(0, 19)}.json`;
    a.click();
    URL.revokeObjectURL(url);
  }

  const filteredAudit = useMemo(() => {
    const q = auditFilter.trim().toLowerCase();
    if (!q) return audit;
    return audit.filter(
      (a) =>
        a.action.toLowerCase().includes(q) ||
        (a.machine_id ?? "").toLowerCase().includes(q) ||
        a.actor.toLowerCase().includes(q)
    );
  }, [audit, auditFilter]);

  return (
    <div className="min-h-screen bg-[#060911] text-slate-100 flex flex-col">
      {authRequired && (
        <div className="fixed inset-0 z-50 bg-slate-950/85 backdrop-blur-sm flex items-center justify-center p-4">
          <div className="w-full max-w-md rounded-2xl border border-slate-700 bg-slate-900 p-6 shadow-2xl space-y-4">
            <div className="flex items-center gap-2 text-emerald-300 font-semibold">
              <Lock className="w-5 h-5" />
              <span>shade Operator Authentication Required</span>
            </div>
            <p className="text-xs text-slate-400">
              Enter your <code className="text-slate-200">SHADE_API_KEY</code> Bearer token to unlock
              telemetry, Shadow-Fork triggers, and egress containment controls.
            </p>
            <input
              type="password"
              value={tokenInput}
              onChange={(e) => setTokenInput(e.target.value)}
              placeholder="Bearer token…"
              className="w-full rounded-lg bg-slate-950 border border-slate-700 px-3.5 py-2 text-sm font-mono text-slate-100 focus:outline-none focus:border-emerald-500"
            />
            <button
              onClick={() => {
                const tok = tokenInput.trim();
                sessionStorage.setItem("shade_api_key", tok);
                setApiToken(tok);
                setAuthRequired(false);
              }}
              className="w-full py-2 rounded-lg bg-emerald-500/20 text-emerald-200 border border-emerald-500/40 hover:bg-emerald-500/30 font-mono text-xs"
            >
              Authenticate Operator Session
            </button>
          </div>
        </div>
      )}
      {/* Top Privacy Guarantee Proof Strip */}
      <div className="bg-emerald-950/60 border-b border-emerald-500/25 px-6 py-2 flex flex-wrap items-center justify-between gap-3 text-xs">
        <div className="flex items-center gap-2 text-emerald-300 font-medium">
          <ShieldCheck className="w-4 h-4 text-emerald-400 shrink-0" />
          <span>ZERO-INSPECTION PRIVACY GUARANTEE:</span>
          <span className="font-mono bg-emerald-900/60 border border-emerald-500/30 px-2 py-0.5 rounded">
            {status?.privacy.guest_ram_bytes_read ?? 0} B Guest RAM
          </span>
          <span className="font-mono bg-emerald-900/60 border border-emerald-500/30 px-2 py-0.5 rounded">
            {status?.privacy.guest_disk_bytes_read ?? 0} B Guest Disk
          </span>
          <span className="font-mono bg-emerald-900/60 border border-emerald-500/30 px-2 py-0.5 rounded">
            {status?.privacy.l7_payload_bytes_read ?? 0} B L7 Payload
          </span>
          <span className="font-mono bg-emerald-900/60 border border-emerald-500/30 px-2 py-0.5 rounded">
            {status?.privacy.in_guest_exec_calls ?? 0} In-Guest Exec
          </span>
        </div>
        <div className="flex items-center gap-4 text-slate-400 font-mono">
          <span>L3/L4 Headers: {formatNum(status?.privacy.l3_l4_headers_observed ?? 0)}</span>
          <span>KVM Exits: {formatNum(status?.privacy.kvm_exits_counted ?? 0)}</span>
          <span className="flex items-center gap-1.5">
            <span
              className={`w-2 h-2 rounded-full ${sseConnected ? "bg-emerald-400 animate-pulse" : "bg-amber-400"}`}
            />
            {sseConnected ? "SSE LIVE" : "POLLING"}
          </span>
        </div>
      </div>

      {/* Main Header */}
      <header className="border-b border-slate-800/80 bg-slate-950/80 backdrop-blur px-6 py-4 flex flex-wrap items-center justify-between gap-4">
        <div className="flex items-center gap-3">
          <div className="w-9 h-9 rounded-lg bg-gradient-to-br from-emerald-500/20 to-cyan-500/20 border border-emerald-500/40 flex items-center justify-center">
            <Shield className="w-5 h-5 text-emerald-400" />
          </div>
          <div>
            <div className="flex items-center gap-2">
              <h1 className="text-lg font-semibold tracking-tight text-white">shade</h1>
              <span className="text-[11px] font-mono px-1.5 py-0.5 rounded bg-slate-800 text-slate-300 border border-slate-700">
                VIRTAX MICROVM GUARD
              </span>
            </div>
            <p className="text-xs text-slate-400">
              Two-Head Fusion Behavioral Classifier &amp; Sub-Second Shadow-Fork Quarantine
            </p>
          </div>
        </div>

        {/* Live Cluster Stats + Policy Switcher */}
        <div className="flex flex-wrap items-center gap-3">
          <div className="flex items-center gap-2 text-xs bg-slate-900 border border-slate-800 rounded-lg px-3 py-1.5">
            <Server className="w-3.5 h-3.5 text-slate-400" />
            <span className="text-slate-400">VMs</span>
            <span className="font-mono font-semibold text-white">{status?.tracked_machines ?? 0}</span>
            <span className="text-slate-700">|</span>
            <GitFork className="w-3.5 h-3.5 text-cyan-400" />
            <span className="text-slate-400">Shadows</span>
            <span className="font-mono font-semibold text-cyan-300">
              {status?.active_shadow_forks ?? 0}/{status?.max_concurrent_shadows ?? 2}
            </span>
            <span className="text-slate-700">|</span>
            <Lock className="w-3.5 h-3.5 text-violet-400" />
            <span className="text-slate-400">Contained</span>
            <span className="font-mono font-semibold text-violet-300">
              {status?.contained_machines ?? 0}
            </span>
          </div>

          <div className="flex items-center bg-slate-900 border border-slate-800 rounded-lg p-0.5 text-xs">
            {(["observe", "shadow_verify", "auto_contain"] as PolicyMode[]).map((mode) => {
              const active = status?.policy_mode === mode;
              return (
                <button
                  key={mode}
                  disabled={busyAction !== null}
                  onClick={() => setPolicyMode(mode)}
                  className={`px-2.5 py-1 rounded-md font-mono transition ${
                    active
                      ? mode === "auto_contain"
                        ? "bg-rose-500/20 text-rose-200 border border-rose-500/40"
                        : mode === "shadow_verify"
                        ? "bg-cyan-500/20 text-cyan-200 border border-cyan-500/40"
                        : "bg-slate-700 text-white border border-slate-600"
                      : "text-slate-400 hover:text-slate-200"
                  }`}
                >
                  {mode}
                </button>
              );
            })}
          </div>
        </div>
      </header>

      {/* Navigation Tabs */}
      <nav className="border-b border-slate-800/70 bg-slate-950/40 px-6 flex items-center gap-2">
        {[
          { id: "fleet" as const, label: "Fleet Risk Matrix", icon: Activity, count: machines.length },
          { id: "theater" as const, label: "Shadow-Fork Verification Theater", icon: GitFork, count: cases.length },
          { id: "audit" as const, label: "Containment & Forensic Audit", icon: Terminal, count: audit.length },
        ].map(({ id, label, icon: Icon, count }) => (
          <button
            key={id}
            onClick={() => setTab(id)}
            className={`flex items-center gap-2 px-4 py-3 text-sm font-medium border-b-2 transition ${
              tab === id
                ? "border-emerald-400 text-white"
                : "border-transparent text-slate-400 hover:text-slate-200"
            }`}
          >
            <Icon className="w-4 h-4" />
            <span>{label}</span>
            <span className="text-xs font-mono px-1.5 py-0.2 rounded bg-slate-800 text-slate-300">
              {count}
            </span>
          </button>
        ))}
      </nav>

      {/* Main Content */}
      <main className="flex-1 p-6 max-w-[1600px] w-full mx-auto">
        {tab === "fleet" && (
          <div className="space-y-6">
            {groupedMachines.length === 0 ? (
              <div className="rounded-xl border border-slate-800 bg-slate-900/40 p-12 text-center">
                <Radio className="w-8 h-8 text-slate-600 mx-auto mb-3 animate-pulse" />
                <p className="text-slate-300 font-medium">Awaiting telemetry windows from shade-agent…</p>
                <p className="text-xs text-slate-500 mt-1">
                  Start <code className="text-emerald-400">shade-agent</code> or run{" "}
                  <code className="text-emerald-400">bash demo/run-demo.sh</code> to populate live Virtax microVMs.
                </p>
              </div>
            ) : (
              groupedMachines.map(([groupTitle, list]) => (
                <section
                  key={groupTitle}
                  className="rounded-xl border border-slate-800/80 bg-slate-900/35 overflow-hidden"
                >
                  <div className="px-4 py-2.5 bg-slate-900/80 border-b border-slate-800 flex items-center justify-between text-xs">
                    <span className="font-mono text-slate-300">{groupTitle}</span>
                    <span className="text-slate-500">{list.length} tracked microVMs</span>
                  </div>
                  <div className="overflow-x-auto">
                    <table className="w-full text-sm">
                      <thead className="text-xs uppercase text-slate-500 border-b border-slate-800/70 bg-slate-950/30">
                        <tr>
                          <th className="text-left py-2.5 px-4">MicroVM</th>
                          <th className="text-left py-2.5 px-3">Tier</th>
                          <th className="text-left py-2.5 px-3">Two-Head Verdict</th>
                          <th className="text-left py-2.5 px-3">Net vs Host</th>
                          <th className="text-left py-2.5 px-3">CPU %</th>
                          <th className="text-left py-2.5 px-3">Net KB/s</th>
                          <th className="text-left py-2.5 px-3">Top Signal</th>
                          <th className="text-right py-2.5 px-4">Actions</th>
                        </tr>
                      </thead>
                      <tbody className="divide-y divide-slate-800/60">
                        {list.map((m) => {
                          const netAbuse = m.scores ? (1 - m.scores.p_net[0]) * 100 : 0;
                          const hostAbuse = m.scores ? (1 - m.scores.p_host[0]) * 100 : 0;
                          const top = m.top_attributions[0];
                          return (
                            <tr
                              key={m.machine_id}
                              onClick={() => setSelectedVmId(m.machine_id)}
                              className="hover:bg-slate-800/35 cursor-pointer transition"
                            >
                              <td className="py-3 px-4">
                                <div className="font-medium text-white">{m.name}</div>
                                <div className="text-xs font-mono text-slate-500">
                                  {m.machine_id} · {m.guest_ip ?? "no-ip"}
                                </div>
                              </td>
                              <td className="py-3 px-3">
                                <span
                                  className={`inline-flex items-center gap-1.5 text-xs font-mono px-2 py-0.5 rounded border ${tierBadge(
                                    m.risk_tier
                                  )}`}
                                >
                                  {m.risk_tier}
                                </span>
                              </td>
                              <td className="py-3 px-3">
                                <div className="font-mono text-xs text-slate-200">
                                  {m.predicted_class}{" "}
                                  <span className="text-slate-400">
                                    ({(m.confidence * 100).toFixed(0)}%)
                                  </span>
                                </div>
                                {m.scores && m.scores.template_drift_score > 0.35 && (
                                  <div className="text-[11px] text-amber-400 font-mono">
                                    drift {(m.scores.template_drift_score * 100).toFixed(0)}%
                                  </div>
                                )}
                              </td>
                              <td className="py-3 px-3 font-mono text-xs">
                                <span className="text-cyan-300">N:{netAbuse.toFixed(0)}%</span>{" "}
                                <span className="text-slate-600">/</span>{" "}
                                <span className="text-amber-300">H:{hostAbuse.toFixed(0)}%</span>
                              </td>
                              <td className="py-3 px-3">
                                <div className="flex items-center gap-2">
                                  <Sparkline data={m.cpu_sparkline} color="#34d399" />
                                  <span className="font-mono text-xs text-slate-400 w-10">
                                    {m.latest_features
                                      ? `${(m.latest_features.cpu_util_mean_10s * 100).toFixed(0)}%`
                                      : "—"}
                                  </span>
                                </div>
                              </td>
                              <td className="py-3 px-3">
                                <Sparkline data={m.net_sparkline} color="#38bdf8" />
                              </td>
                              <td className="py-3 px-3 text-xs font-mono text-slate-400">
                                {top ? `${top.feature}=${formatNum(top.value)}` : "—"}
                              </td>
                              <td
                                className="py-3 px-4 text-right space-x-1.5 whitespace-nowrap"
                                onClick={(e) => e.stopPropagation()}
                              >
                                <button
                                  onClick={() => triggerFork(m.machine_id)}
                                  disabled={busyAction !== null || m.active_case_id !== null}
                                  className="px-2.5 py-1 text-xs font-mono rounded bg-cyan-500/15 text-cyan-300 border border-cyan-500/30 hover:bg-cyan-500/25 disabled:opacity-40"
                                >
                                  Fork
                                </button>
                                {!m.is_contained ? (
                                  <button
                                    onClick={() => containVm(m.machine_id)}
                                    disabled={busyAction !== null}
                                    className="px-2.5 py-1 text-xs font-mono rounded bg-rose-500/15 text-rose-300 border border-rose-500/30 hover:bg-rose-500/25 disabled:opacity-40"
                                  >
                                    Contain
                                  </button>
                                ) : (
                                  <button
                                    onClick={() => restoreVm(m.machine_id)}
                                    disabled={busyAction !== null}
                                    className="px-2.5 py-1 text-xs font-mono rounded bg-emerald-500/15 text-emerald-300 border border-emerald-500/30 hover:bg-emerald-500/25 disabled:opacity-40"
                                  >
                                    Restore Egress
                                  </button>
                                )}
                              </td>
                            </tr>
                          );
                        })}
                      </tbody>
                    </table>
                  </div>
                </section>
              ))
            )}
          </div>
        )}

        {tab === "theater" && (
          <div className="grid grid-cols-1 lg:grid-cols-12 gap-6">
            {/* Case Selector Sidebar */}
            <div className="lg:col-span-4 space-y-2">
              <h2 className="text-xs uppercase font-mono text-slate-400 mb-2">
                Shadow-Fork Cases ({cases.length})
              </h2>
              {cases.length === 0 ? (
                <div className="rounded-xl border border-slate-800 bg-slate-900/40 p-6 text-xs text-slate-400">
                  No Shadow-Fork verifications yet. Alerts in AMBER/RED or manual{" "}
                  <code className="text-cyan-300">Fork</code> clicks appear here live.
                </div>
              ) : (
                cases.map((c) => (
                  <button
                    key={c.case_id}
                    onClick={() => setSelectedCaseId(c.case_id)}
                    className={`w-full text-left p-3.5 rounded-xl border transition ${
                      activeCase?.case_id === c.case_id
                        ? "border-cyan-500/60 bg-cyan-950/25"
                        : "border-slate-800 bg-slate-900/40 hover:border-slate-700"
                    }`}
                  >
                    <div className="flex items-center justify-between gap-2">
                      <span className="font-medium text-white text-sm">{c.machine_name}</span>
                      <span
                        className={`text-[11px] font-mono px-2 py-0.5 rounded border ${
                          c.verdict === "CONFIRMED_ABUSE"
                            ? "bg-rose-500/15 text-rose-300 border-rose-500/40"
                            : c.verdict === "FALSE_POSITIVE_CLEARED"
                            ? "bg-emerald-500/15 text-emerald-300 border-emerald-500/40"
                            : "bg-cyan-500/15 text-cyan-300 border-cyan-500/40 animate-pulse"
                        }`}
                      >
                        {c.verdict === "PENDING" ? c.phase : c.verdict}
                      </span>
                    </div>
                    <div className="text-xs font-mono text-slate-400 mt-1 flex items-center justify-between">
                      <span>{c.suspected_class}</span>
                      <span>
                        Pt: {c.capture_latency_ms ?? "—"}ms · Boot: {c.boot_latency_ms ?? "—"}ms
                      </span>
                    </div>
                  </button>
                ))
              )}
            </div>

            {/* Active Verification Theater Stage */}
            <div className="lg:col-span-8">
              {activeCase ? (
                <div className="rounded-xl border border-slate-800 bg-slate-900/50 p-6 space-y-6">
                  <div className="flex flex-wrap items-start justify-between gap-4 border-b border-slate-800 pb-4">
                    <div>
                      <div className="flex items-center gap-2">
                        <span className="text-xs font-mono text-cyan-400">{activeCase.case_id}</span>
                        <span className="text-slate-600">·</span>
                        <span className="text-xs font-mono text-slate-400">
                          {activeCase.machine_id}
                        </span>
                      </div>
                      <h2 className="text-xl font-semibold text-white mt-1">
                        {activeCase.machine_name} — Suspected{" "}
                        <span className="text-amber-300 font-mono">
                          {activeCase.suspected_class}
                        </span>
                      </h2>
                      <p className="text-xs text-slate-400 mt-1">{activeCase.trigger_reason}</p>
                    </div>
                    <div className="flex items-center gap-2">
                      {activeCase.verdict === "CONFIRMED_ABUSE" && !activeCaseOrigVm?.is_contained && (
                        <button
                          onClick={() => containVm(activeCase.machine_id)}
                          className="px-3 py-1.5 text-xs font-mono rounded-lg bg-rose-500/20 text-rose-200 border border-rose-500/40 hover:bg-rose-500/30"
                        >
                          Apply Egress Quarantine
                        </button>
                      )}
                      {activeCaseOrigVm?.is_contained && (
                        <button
                          onClick={() => restoreVm(activeCase.machine_id)}
                          className="px-3 py-1.5 text-xs font-mono rounded-lg bg-emerald-500/20 text-emerald-200 border border-emerald-500/40 hover:bg-emerald-500/30 flex items-center gap-1.5"
                        >
                          <RotateCcw className="w-3.5 h-3.5" />
                          Restore Original Egress
                        </button>
                      )}
                    </div>
                  </div>

                  {/* 5-Step Animated Timeline */}
                  <div className="grid grid-cols-1 md:grid-cols-5 gap-3">
                    {[
                      {
                        step: "1. Triggered",
                        done: true,
                        detail: `${(activeCase.trigger_confidence * 100).toFixed(0)}% conf`,
                      },
                      {
                        step: "2. Point Captured",
                        done: activeCase.capture_latency_ms !== null,
                        detail: activeCase.capture_latency_ms
                          ? `${activeCase.capture_latency_ms} ms`
                          : "capturing…",
                      },
                      {
                        step: "3. Shadow Booted",
                        done: activeCase.boot_latency_ms !== null,
                        detail: activeCase.boot_latency_ms
                          ? `${activeCase.boot_latency_ms} ms`
                          : "booting…",
                      },
                      {
                        step: "4. Sinkhole Observe",
                        done:
                          activeCase.phase === "VERDICT" ||
                          activeCase.phase === "CLEANUP" ||
                          activeCase.phase === "COMPLETED",
                        detail: `${activeCase.observe_duration_sec}s isolated`,
                      },
                      {
                        step: "5. Verdict & Destroy",
                        done: activeCase.phase === "COMPLETED",
                        detail:
                          activeCase.verdict === "PENDING" ? "running…" : activeCase.verdict,
                      },
                    ].map((s, idx) => (
                      <div
                        key={idx}
                        className={`rounded-lg border p-3 ${
                          s.done
                            ? "border-emerald-500/35 bg-emerald-950/20"
                            : "border-slate-800 bg-slate-950/40"
                        }`}
                      >
                        <div className="flex items-center gap-1.5 text-xs font-medium text-slate-200">
                          {s.done ? (
                            <CheckCircle2 className="w-3.5 h-3.5 text-emerald-400 shrink-0" />
                          ) : (
                            <Activity className="w-3.5 h-3.5 text-cyan-400 animate-spin shrink-0" />
                          )}
                          <span>{s.step}</span>
                        </div>
                        <div className="text-xs font-mono text-slate-400 mt-1.5">{s.detail}</div>
                      </div>
                    ))}
                  </div>

                  {/* Live Quarantine Sinkhole Counters */}
                  <div className="grid grid-cols-2 sm:grid-cols-5 gap-3">
                    {[
                      {
                        label: "TCP Handshakes / SYNs",
                        val: `${activeCase.sinkhole_tcp_handshakes ?? 0} / ${activeCase.sinkhole_tcp_syns}`,
                        color: "text-rose-300",
                      },
                      {
                        label: "Bytes Trapped (0B L7)",
                        val:
                          activeCase.sinkhole_bytes_attempted >= 1024
                            ? `${(activeCase.sinkhole_bytes_attempted / 1024).toFixed(1)} KB`
                            : `${activeCase.sinkhole_bytes_attempted} B`,
                        color: "text-amber-300",
                      },
                      {
                        label: "Fake DNS / Ports",
                        val: `${activeCase.sinkhole_dns_queries} / ${activeCase.sinkhole_unique_ports}`,
                        color: "text-cyan-300",
                      },
                      {
                        label: "Host Specialist P(Miner)",
                        val:
                          activeCase.shadow_host_miner_prob !== null &&
                          activeCase.shadow_host_miner_prob !== undefined
                            ? `${(activeCase.shadow_host_miner_prob * 100).toFixed(1)}%`
                            : "sampling…",
                        color:
                          (activeCase.shadow_host_miner_prob ?? 0) >= 0.75
                            ? "text-rose-300"
                            : "text-emerald-300",
                      },
                      {
                        label: "Shadow CPU / Exit",
                        val:
                          activeCase.early_exit_sec != null
                            ? `Early ${activeCase.early_exit_sec}s`
                            : activeCase.shadow_cpu_mean !== null
                            ? `${(activeCase.shadow_cpu_mean * 100).toFixed(0)}% CPU`
                            : "sampling…",
                        color: "text-violet-300",
                      },
                    ].map((card) => (
                      <div
                        key={card.label}
                        className="rounded-lg bg-slate-950/70 border border-slate-800 p-3.5"
                      >
                        <div className="text-[11px] uppercase text-slate-500">{card.label}</div>
                        <div className={`text-lg font-mono font-semibold mt-1 ${card.color}`}>
                          {card.val}
                        </div>
                      </div>
                    ))}
                  </div>

                  {activeCaseOrigVm?.containment_diff && (
                    <div className="rounded-lg bg-violet-950/30 border border-violet-500/35 px-4 py-2.5 text-xs font-mono text-violet-200 flex items-center gap-2">
                      <Lock className="w-3.5 h-3.5 text-violet-400 shrink-0" />
                      <span>Virtax Egress Diff: {activeCaseOrigVm.containment_diff}</span>
                    </div>
                  )}

                  {/* Verdict Banner & Forensic Point */}
                  <div
                    className={`rounded-xl border p-4 ${
                      activeCase.verdict === "CONFIRMED_ABUSE"
                        ? "border-rose-500/40 bg-rose-950/25"
                        : activeCase.verdict === "FALSE_POSITIVE_CLEARED"
                        ? "border-emerald-500/40 bg-emerald-950/25"
                        : "border-cyan-500/30 bg-cyan-950/20"
                    }`}
                  >
                    <div className="flex items-center justify-between flex-wrap gap-2">
                      <div className="flex items-center gap-2 font-semibold text-sm">
                        {activeCase.verdict === "CONFIRMED_ABUSE" ? (
                          <ShieldAlert className="w-4 h-4 text-rose-400" />
                        ) : activeCase.verdict === "FALSE_POSITIVE_CLEARED" ? (
                          <ShieldCheck className="w-4 h-4 text-emerald-400" />
                        ) : (
                          <Eye className="w-4 h-4 text-cyan-400" />
                        )}
                        <span>
                          {activeCase.verdict_details ??
                            "Observing shadow clone inside isolated shade-quarantine network…"}
                        </span>
                      </div>
                      {activeCase.forensic_point_retained && activeCase.point_id && (
                        <span className="text-xs font-mono px-2.5 py-1 rounded bg-slate-900 border border-slate-700 text-amber-300">
                          Forensic Point: {activeCase.point_id}
                        </span>
                      )}
                    </div>
                  </div>
                </div>
              ) : (
                <div className="rounded-xl border border-slate-800 bg-slate-900/30 p-12 text-center text-slate-500 text-sm">
                  Select or trigger a Shadow-Fork case to view the live verification timeline.
                </div>
              )}
            </div>
          </div>
        )}

        {tab === "audit" && (
          <div className="space-y-4">
            <div className="flex flex-wrap items-center justify-between gap-3">
              <input
                type="text"
                value={auditFilter}
                onChange={(e) => setAuditFilter(e.target.value)}
                placeholder="Filter by action, machine ID, or actor…"
                className="bg-slate-900 border border-slate-800 rounded-lg px-3.5 py-2 text-sm text-slate-200 w-80 focus:outline-none focus:border-emerald-500/50"
              />
              <button
                onClick={exportAuditJson}
                className="flex items-center gap-2 px-3.5 py-2 rounded-lg text-xs font-mono bg-emerald-500/15 text-emerald-300 border border-emerald-500/35 hover:bg-emerald-500/25"
              >
                <Download className="w-4 h-4" />
                Export Privacy-Clean Incident JSON
              </button>
            </div>
            <div className="rounded-xl border border-slate-800 bg-slate-900/40 overflow-hidden">
              <table className="w-full text-xs">
                <thead className="bg-slate-950/60 text-slate-500 uppercase border-b border-slate-800">
                  <tr>
                    <th className="text-left py-2.5 px-4">Timestamp</th>
                    <th className="text-left py-2.5 px-3">Actor</th>
                    <th className="text-left py-2.5 px-3">Action</th>
                    <th className="text-left py-2.5 px-3">Machine</th>
                    <th className="text-left py-2.5 px-4">Metadata (Zero Payload)</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-slate-800/60 font-mono">
                  {filteredAudit.map((entry) => (
                    <tr key={entry.id} className="hover:bg-slate-800/25">
                      <td className="py-2.5 px-4 text-slate-400 whitespace-nowrap">
                        {entry.timestamp.replace("T", " ").slice(0, 19)}Z
                      </td>
                      <td className="py-2.5 px-3 text-slate-300">{entry.actor}</td>
                      <td className="py-2.5 px-3 text-emerald-300">{entry.action}</td>
                      <td className="py-2.5 px-3 text-cyan-300">{entry.machine_id ?? "—"}</td>
                      <td className="py-2.5 px-4 text-slate-400 truncate max-w-md">
                        {JSON.stringify(entry.details)}
                      </td>
                    </tr>
                  ))}
                  {filteredAudit.length === 0 && (
                    <tr>
                      <td colSpan={5} className="py-8 text-center text-slate-500">
                        No audit events recorded yet.
                      </td>
                    </tr>
                  )}
                </tbody>
              </table>
            </div>
          </div>
        )}
      </main>

      {/* Explainability Drawer for Selected MicroVM */}
      {selectedVm && (
        <div className="fixed inset-0 bg-black/60 backdrop-blur-xs z-50 flex justify-end">
          <div className="w-full max-w-lg bg-slate-950 border-l border-slate-800 h-full overflow-y-auto p-6 space-y-6">
            <div className="flex items-start justify-between">
              <div>
                <div className="text-xs font-mono text-slate-400">{selectedVm.machine_id}</div>
                <h3 className="text-lg font-semibold text-white">{selectedVm.name}</h3>
              </div>
              <button
                onClick={() => setSelectedVmId(null)}
                className="p-1.5 rounded-lg hover:bg-slate-800 text-slate-400"
              >
                <X className="w-4 h-4" />
              </button>
            </div>

            {selectedVm.scores && (
              <div className="space-y-3">
                <div className="text-xs uppercase font-mono text-slate-400 flex items-center justify-between">
                  <span>Two-Head Fusion Probabilities</span>
                  <span className="text-slate-500">
                    Disagreement: {(selectedVm.scores.head_disagreement * 100).toFixed(0)}%
                  </span>
                </div>
                <div className="space-y-2">
                  {CLASSES.map((cls, i) => {
                    const pn = (selectedVm.scores!.p_net[i] ?? 0) * 100;
                    const ph = (selectedVm.scores!.p_host[i] ?? 0) * 100;
                    const pf = (selectedVm.scores!.p_fused[i] ?? 0) * 100;
                    return (
                      <div key={cls} className="text-xs">
                        <div className="flex justify-between font-mono mb-1">
                          <span className="text-slate-300">{cls}</span>
                          <span className="text-slate-400">
                            Net {pn.toFixed(0)}% · Host {ph.toFixed(0)}% ·{" "}
                            <strong className="text-white">Fused {pf.toFixed(0)}%</strong>
                          </span>
                        </div>
                        <div className="h-2 bg-slate-900 rounded-full overflow-hidden">
                          <div
                            className={`h-full ${
                              cls === "benign" ? "bg-emerald-500" : "bg-rose-500"
                            }`}
                            style={{ width: `${Math.min(100, pf)}%` }}
                          />
                        </div>
                      </div>
                    );
                  })}
                </div>
              </div>
            )}

            <div className="space-y-2.5">
              <div className="text-xs uppercase font-mono text-slate-400 flex items-center gap-1.5">
                <Cpu className="w-3.5 h-3.5 text-emerald-400" />
                <span>Top 3 Host/Network Feature Attributions</span>
              </div>
              {selectedVm.top_attributions.map((a) => (
                <div
                  key={a.feature}
                  className="rounded-lg border border-slate-800 bg-slate-900/60 p-3 text-xs font-mono"
                >
                  <div className="flex justify-between text-slate-200">
                    <span>{a.feature}</span>
                    <span className="text-cyan-300">{a.head}</span>
                  </div>
                  <div className="flex justify-between text-slate-400 mt-1">
                    <span>
                      live: <strong className="text-white">{formatNum(a.value)}</strong> (baseline:{" "}
                      {formatNum(a.baseline_mean)})
                    </span>
                    <span className={Math.abs(a.z_score) > 2.5 ? "text-amber-300" : "text-slate-400"}>
                      z={a.z_score.toFixed(2)}
                    </span>
                  </div>
                </div>
              ))}
            </div>

            {selectedVm.forensic_point_id && (
              <div className="rounded-lg border border-amber-500/30 bg-amber-950/20 p-3 text-xs font-mono flex items-center gap-2 text-amber-200">
                <AlertTriangle className="w-4 h-4 shrink-0" />
                <span>Retained Forensic Point: {selectedVm.forensic_point_id}</span>
              </div>
            )}
          </div>
        </div>
      )}
    </div>
  );
}
