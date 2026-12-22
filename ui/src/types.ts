export type ThreatClass =
  | "benign"
  | "cryptominer"
  | "net_scanner"
  | "c2_beacon"
  | "data_exfil";

export type RiskTier = "GREEN" | "AMBER" | "VERIFYING" | "RED" | "CONTAINED";
export type PolicyMode = "observe" | "shadow_verify" | "auto_contain";

export interface PrivacyCounters {
  guest_ram_bytes_read: number;
  guest_disk_bytes_read: number;
  l7_payload_bytes_read: number;
  in_guest_exec_calls: number;
  l3_l4_headers_observed: number;
  kvm_exits_counted: number;
  feature_windows_processed: number;
}

export interface ClusterStatus {
  status: string;
  policy_mode: PolicyMode;
  label_policies: Record<string, PolicyMode>;
  tracked_machines: number;
  active_shadow_forks: number;
  max_concurrent_shadows: number;
  contained_machines: number;
  pmu_mode: string;
  auth_enabled?: boolean;
  transparent_sinkhole_cidr?: string | null;
  privacy: PrivacyCounters;
  uptime_sec: number;
}

export interface TwoHeadScores {
  p_net: number[];
  p_host: number[];
  p_fused: number[];
  predicted_class: ThreatClass;
  confidence: number;
  max_abuse_prob: number;
  head_disagreement: number;
  anomaly_score: number;
  template_drift_score: number;
  pmu_used: boolean;
}

export interface FeatureAttribution {
  feature: string;
  value: number;
  baseline_mean: number;
  z_score: number;
  contribution: number;
  head: string;
}

export interface FeatureVector {
  cpu_util_mean_10s: number;
  cpu_util_stddev_10s: number;
  kvm_exit_rate: number;
  kvm_hlt_ratio: number;
  pmu_ipc: number;
  pmu_llc_miss_ratio: number;
  disk_write_bps: number;
  disk_read_bps: number;
  net_egress_bps: number;
  net_ingress_bps: number;
  net_syn_ack_ratio: number;
  net_unique_dst_ports_10s: number;
  net_iat_cv_60s: number;
  net_long_lived_low_bw_flows: number;
  [key: string]: number;
}

export interface MachineView {
  machine_id: string;
  name: string;
  worker: string;
  labels: Record<string, string>;
  source_point_id: string | null;
  guest_ip: string | null;
  risk_tier: RiskTier;
  predicted_class: ThreatClass;
  confidence: number;
  scores: TwoHeadScores | null;
  top_attributions: FeatureAttribution[];
  latest_features: FeatureVector | null;
  baseline_means: Record<string, number> | null;
  cpu_sparkline: number[];
  net_sparkline: number[];
  is_contained: boolean;
  containment_diff?: string | null;
  forensic_point_id: string | null;
  active_case_id: string | null;
  last_seen: string;
}

export interface ShadowCase {
  case_id: string;
  machine_id: string;
  machine_name: string;
  worker: string;
  triggered_at: string;
  completed_at: string | null;
  trigger_reason: string;
  suspected_class: ThreatClass;
  trigger_confidence: number;
  phase:
    | "TRIGGERED"
    | "CAPTURE_POINT"
    | "BOOT_SHADOW"
    | "OBSERVE"
    | "VERDICT"
    | "CLEANUP"
    | "COMPLETED"
    | "FAILED";
  verdict: "PENDING" | "CONFIRMED_ABUSE" | "FALSE_POSITIVE_CLEARED" | "ABORTED";
  point_id: string | null;
  forensic_point_retained: boolean;
  shadow_machine_id: string | null;
  capture_latency_ms: number | null;
  boot_latency_ms: number | null;
  observe_duration_sec: number;
  sinkhole_dns_queries: number;
  sinkhole_tcp_syns: number;
  sinkhole_tcp_handshakes?: number;
  sinkhole_unique_ports: number;
  sinkhole_bytes_attempted: number;
  shadow_cpu_mean: number | null;
  shadow_hlt_ratio: number | null;
  shadow_host_miner_prob?: number | null;
  early_exit_sec?: number | null;
  containment_applied: boolean;
  verdict_details: string | null;
  trigger_attributions: FeatureAttribution[];
}

export interface AuditEntry {
  id: string;
  timestamp: string;
  actor: string;
  action: string;
  machine_id: string | null;
  case_id: string | null;
  details: Record<string, unknown>;
}
