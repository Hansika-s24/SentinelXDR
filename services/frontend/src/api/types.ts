// Shared API types — mirror the backend UnifiedEvent/Signal/Incident contracts.
// Kept in one place so components consume a single typed shape.

export type Severity = 'informational' | 'low' | 'medium' | 'high' | 'critical';

export interface MitreTechnique {
  technique_id: string;
  technique_name?: string | null;
  tactic?: string | null;
}

export interface RiskComponent {
  name: string;
  points: number;
  detail: string;
}

export interface RiskBreakdown {
  total: number;
  components: RiskComponent[];
}

export interface Signal {
  signal_id: string;
  rule_id: string;
  title: string;
  severity: Severity;
  observables: string[];
  mitre: MitreTechnique[];
  risk_score: number;
  risk_breakdown?: RiskBreakdown | null;
  event_count: number;
  tags: string[];
}

export interface TimelineEntry {
  timestamp: string;
  kind: string;
  summary: string;
  ref_id?: string | null;
}

export interface Incident {
  incident_id: string;
  title: string;
  status: string;
  severity: Severity;
  risk_score: number;
  signals: Signal[];
  timeline: TimelineEntry[];
  asset_hostname?: string | null;
  observables: string[];
  tags: string[];
  created_at: string;
  updated_at: string;
  external_ref?: string | null;
}

export interface AnalystReport {
  summary: string;
  likely_attack_path: string[];
  recommended_actions: string[];
  confidence: number;
  generated_by_fallback: boolean;
}

export interface ReportStats {
  total_incidents: number;
  by_severity: Record<string, number>;
  average_risk: number;
  attack_coverage: Record<string, number>;
  top_assets: [string, number][];
}

export interface Dashboard {
  stats: ReportStats;
  recent_incidents: Incident[];
  open_count: number;
}

export interface Asset {
  hostname: string;
  ip?: string | null;
  criticality: string;
  owner?: string | null;
  tags: string[];
}
