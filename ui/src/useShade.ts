import { useCallback, useEffect, useState } from "react";
import type { AuditEntry, ClusterStatus, MachineView, PolicyMode, ShadowCase } from "./types";

const KEY = "shade_api_key";
const POLL_MS = 5000;

type Link = "connecting" | "live" | "polling" | "offline";

async function failure(res: Response): Promise<string> {
  const body = (await res.text().catch(() => "")).trim();
  return body || `HTTP ${res.status}`;
}

/** Live controller state, plus the actions an operator can take on it. */
export function useShade() {
  const [status, setStatus] = useState<ClusterStatus | null>(null);
  const [machines, setMachines] = useState<MachineView[]>([]);
  const [cases, setCases] = useState<ShadowCase[]>([]);
  const [audit, setAudit] = useState<AuditEntry[]>([]);
  const [streaming, setStreaming] = useState(false);
  const [reachable, setReachable] = useState<boolean | null>(null);
  const [token, setToken] = useState(() => sessionStorage.getItem(KEY) ?? "");
  const [locked, setLocked] = useState(false);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);

  const call = useCallback(
    (path: string, init: RequestInit = {}) => {
      const headers = new Headers(init.headers);
      if (token) headers.set("Authorization", `Bearer ${token}`);
      return fetch(`/api/v1/${path}`, { ...init, headers });
    },
    [token],
  );

  const refresh = useCallback(async () => {
    try {
      const [s, m, c, a] = await Promise.all([
        call("status"),
        call("machines"),
        call("cases"),
        call("audit"),
      ]);
      setReachable(true);
      if (s.status === 401 || m.status === 401) {
        setLocked(true);
        return;
      }
      setLocked(false);
      if (s.ok) setStatus(await s.json());
      if (m.ok) setMachines(await m.json());
      if (c.ok) setCases(await c.json());
      if (a.ok) setAudit(await a.json());
    } catch {
      setReachable(false);
    }
  }, [call]);

  useEffect(() => {
    void refresh();
  }, [refresh]);

  useEffect(() => {
    if (locked) return;
    const poll = setInterval(refresh, POLL_MS);
    return () => clearInterval(poll);
  }, [locked, refresh]);

  const authenticated = status !== null && !locked;
  useEffect(() => {
    if (!authenticated) {
      setStreaming(false);
      return;
    }
    const query = token ? `?token=${encodeURIComponent(token)}` : "";
    const stream = new EventSource(`/api/v1/stream${query}`);
    stream.onopen = () => setStreaming(true);
    stream.onerror = () => setStreaming(false);
    stream.onmessage = (ev) => {
      let msg: { event?: string; data?: unknown };
      try {
        msg = JSON.parse(ev.data);
      } catch {
        return;
      }
      switch (msg.event) {
        case "status":
          setStatus(msg.data as ClusterStatus);
          break;
        case "machine_updated": {
          const next = msg.data as MachineView;
          setMachines((prev) => [...prev.filter((x) => x.machine_id !== next.machine_id), next]);
          break;
        }
        case "case_updated": {
          const next = msg.data as ShadowCase;
          setCases((prev) => [next, ...prev.filter((x) => x.case_id !== next.case_id)]);
          break;
        }
        case "audit": {
          const next = msg.data as AuditEntry;
          setAudit((prev) => [next, ...prev.filter((x) => x.id !== next.id)].slice(0, 200));
          break;
        }
      }
    };
    return () => {
      stream.close();
    };
  }, [authenticated, token]);

  /** Runs one operator action. Any failure lands in `error`, so none is silent. */
  async function act<T>(label: string, path: string, init: RequestInit, read: (r: Response) => Promise<T>) {
    setBusy(true);
    setError(null);
    try {
      const res = await call(path, init);
      if (!res.ok) {
        if (res.status === 401) setLocked(true);
        setError(`${label} failed. ${await failure(res)}`);
        return null;
      }
      return await read(res);
    } catch {
      setError(`${label} failed. The controller did not answer.`);
      return null;
    } finally {
      setBusy(false);
    }
  }

  const json = (body: unknown): RequestInit => ({
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify(body),
  });

  const link: Link =
    reachable === false ? "offline" : streaming ? "live" : reachable ? "polling" : "connecting";

  return {
    status,
    machines,
    cases,
    audit,
    link,
    locked,
    rejected: locked && token !== "",
    busy,
    error,
    dismissError: () => setError(null),
    signIn(next: string) {
      sessionStorage.setItem(KEY, next);
      setToken(next);
    },
    async setPolicy(mode: PolicyMode) {
      const next = await act("Changing the policy", "policy", { method: "PUT", ...json({ mode }) }, (r) =>
        r.json() as Promise<ClusterStatus>,
      );
      if (next) setStatus(next);
    },
    /** Returns the new case id, or null when the fork was refused. */
    async fork(id: string): Promise<string | null> {
      const started = await act("The fork", `machines/${id}/fork`, { method: "POST" }, (r) =>
        r.json() as Promise<{ case_id: string }>,
      );
      await refresh();
      return started?.case_id ?? null;
    },
    async contain(id: string) {
      const init = { method: "POST", ...json({ reason: "Operator UI egress quarantine" }) };
      await act("Containment", `machines/${id}/contain`, init, async () => true);
      await refresh();
    },
    async restore(id: string) {
      await act("Restoring egress", `machines/${id}/restore`, { method: "POST" }, async () => true);
      await refresh();
    },
    async exportAudit() {
      const blob = await act("The export", "audit/export", {}, (r) => r.blob());
      if (!blob) return;
      const url = URL.createObjectURL(blob);
      const a = document.createElement("a");
      a.href = url;
      a.download = `shade-incident-bundle-${new Date().toISOString().slice(0, 19)}.json`;
      a.click();
      URL.revokeObjectURL(url);
    },
  };
}

export type Shade = ReturnType<typeof useShade>;
