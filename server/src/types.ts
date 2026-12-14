export type Severity = "critical" | "high" | "medium" | "low" | "info";

// ---------- Risk Assessment ----------
export type RiskStatus = "open" | "mitigating" | "accepted" | "closed";
export interface Risk {
  id: string;
  title: string;
  asset: string;
  category: string; // e.g. Access Control, Data Protection (ISO 27001 / NIST CSF aligned)
  likelihood: 1 | 2 | 3 | 4 | 5;
  impact: 1 | 2 | 3 | 4 | 5;
  owner: string;
  status: RiskStatus;
  treatment: string;
  dueDate?: string;
  createdAt: string;
}

// ---------- SOC ----------
export type ConnectorCategory = "siem" | "edr" | "other";
export interface SocAlert {
  id: string;
  source: string; // connector id
  sourceName: string;
  category: ConnectorCategory;
  title: string;
  severity: Severity;
  host?: string;
  user?: string;
  mitreTactic?: string;
  status: "new" | "triaging" | "escalated" | "resolved" | "false_positive";
  timestamp: string;
}

// ---------- VAPT / Pen Testing ----------
export type EngagementType = "vulnerability_assessment" | "penetration_test" | "web_app" | "network" | "cloud" | "red_team";
export type EngagementStatus = "planning" | "in_progress" | "reporting" | "completed";
export interface Engagement {
  id: string;
  name: string;
  client: string;
  type: EngagementType;
  scope: string[];
  status: EngagementStatus;
  startDate: string;
  endDate?: string;
  lead: string;
  /** Executive summary written by the tester; used in the PDF report. */
  summary: string;
}
export interface Finding {
  id: string;
  engagementId: string;
  title: string;
  severity: Severity;
  cvss: number;
  /** CVSS v3.1 vector; when present, cvss and severity are computed from it. */
  cvssVector?: string;
  cwe?: string;
  affected: string;
  status: "open" | "remediated" | "retest" | "risk_accepted";
  recommendation: string;
  description: string;
  /** Proof of concept / steps to reproduce. */
  evidence: string;
  discoveredAt: string;
}
