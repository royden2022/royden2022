import { randomUUID } from "node:crypto";
import type { Engagement, Finding, Risk, SocAlert } from "../types.js";
import { db } from "./db.js";

/**
 * Sample data written to the database on first run (when the tables are empty),
 * so the dashboard is usable immediately. Disable with RHR_SEED_DEMO=false.
 */
const daysAgo = (d: number) => new Date(Date.now() - d * 86_400_000).toISOString();

const sample = {
  risks: [
    { id: randomUUID(), title: "Unpatched internet-facing VPN gateway", asset: "VPN Gateway", category: "Vulnerability Management", likelihood: 4, impact: 5, owner: "Network Team", status: "mitigating", treatment: "Apply vendor patch; enforce MFA", dueDate: daysAgo(-7), createdAt: daysAgo(20) },
    { id: randomUUID(), title: "Shared admin accounts on core servers", asset: "Domain Controllers", category: "Access Control", likelihood: 3, impact: 5, owner: "IT Ops", status: "open", treatment: "Implement PAM and named admin accounts", createdAt: daysAgo(15) },
    { id: randomUUID(), title: "No offline backups of citizen records DB", asset: "Records Database", category: "Business Continuity", likelihood: 2, impact: 5, owner: "DBA", status: "open", treatment: "Immutable/offline backup with quarterly restore test", createdAt: daysAgo(12) },
    { id: randomUUID(), title: "Phishing susceptibility of staff", asset: "Workforce", category: "Human Factor", likelihood: 4, impact: 3, owner: "HR / Security Awareness", status: "mitigating", treatment: "Quarterly phishing simulations and training", createdAt: daysAgo(40) },
    { id: randomUUID(), title: "Legacy TLS 1.0 on public web portal", asset: "Public Web Portal", category: "Cryptography", likelihood: 3, impact: 3, owner: "Web Team", status: "open", treatment: "Disable TLS<1.2, update cipher suites", createdAt: daysAgo(9) },
    { id: randomUUID(), title: "Vendor remote access without logging", asset: "Third-party Access", category: "Third-Party Risk", likelihood: 2, impact: 4, owner: "Procurement", status: "accepted", treatment: "Risk accepted until contract renewal", createdAt: daysAgo(60) },
    { id: randomUUID(), title: "Missing EDR on 12% of endpoints", asset: "Endpoints", category: "Endpoint Security", likelihood: 3, impact: 4, owner: "Desktop Support", status: "mitigating", treatment: "Complete EDR rollout", createdAt: daysAgo(5) },
    { id: randomUUID(), title: "Default credentials on CCTV NVR", asset: "Physical Security", category: "Configuration", likelihood: 2, impact: 2, owner: "Facilities", status: "closed", treatment: "Credentials rotated", createdAt: daysAgo(90) },
  ] as Risk[],

  engagements: [] as Engagement[],
  findings: [] as Finding[],
};

const e1: Engagement = { id: randomUUID(), name: "Q4 External Network VAPT", client: "Internal", type: "network", scope: ["203.0.113.0/26", "vpn.example.gov"], status: "reporting", startDate: daysAgo(18), endDate: daysAgo(4), lead: "Lead Pentester", summary: "The external perimeter was assessed over two weeks. One critical issue on the VPN appliance exposes the internal network to unauthenticated remote compromise and should be remediated immediately. Remaining issues are configuration weaknesses on supporting services." };
const e2: Engagement = { id: randomUUID(), name: "Citizen Portal Web App Pentest", client: "Internal", type: "web_app", scope: ["https://portal.example.gov"], status: "in_progress", startDate: daysAgo(6), lead: "Lead Pentester", summary: "" };
const e3: Engagement = { id: randomUUID(), name: "Cloud Configuration Review", client: "Agency A", type: "cloud", scope: ["AWS account 1111-2222-3333"], status: "planning", startDate: daysAgo(-3), lead: "TBD", summary: "" };
sample.engagements.push(e1, e2, e3);

const f = (engagementId: string, title: string, severity: Finding["severity"], cvss: number, affected: string, cwe: string, recommendation: string, status: Finding["status"] = "open", d = 3): Finding => ({
  id: randomUUID(), engagementId, title, severity, cvss, affected, cwe, recommendation, status, discoveredAt: daysAgo(d),
  description: SAMPLE_TEXT[title]?.[0] ?? "", evidence: SAMPLE_TEXT[title]?.[1] ?? "",
});
const SAMPLE_TEXT: Record<string, [string, string]> = {
  "VPN appliance vulnerable to known RCE": [
    "The internet-facing VPN appliance runs a firmware version affected by a publicly disclosed, unauthenticated remote code execution vulnerability. Exploit code is publicly available and the flaw is known to be exploited in the wild.",
    "Version banner returned by the appliance login page matched an affected release. Exploitation was not attempted, per the rules of engagement.",
  ],
  "SQL injection in search parameter": [
    "The q parameter of the search API is concatenated into a SQL statement without parameterisation. An unauthenticated attacker can read arbitrary data from the application database.",
    "GET /api/search?q=test'+AND+1=1--  returns results\nGET /api/search?q=test'+AND+1=2--  returns no results\nBoolean-based blind injection confirmed; database version enumerated.",
  ],
  "IDOR on document download": [
    "Document downloads are authorised only by possession of the numeric document ID. Any authenticated user can retrieve other citizens' documents by changing the ID.",
    "As test user A, requesting /documents/10452 (owned by test user B) returned HTTP 200 with the document contents.",
  ],
  "Stored XSS in feedback form": [
    "Feedback messages are rendered in the staff back-office without output encoding, allowing script execution in an administrator's browser session.",
    "Payload <img src=x onerror=alert(document.domain)> submitted via /feedback executed when the message was opened in the admin view.",
  ],
};
sample.findings.push(
  f(e1.id, "VPN appliance vulnerable to known RCE", "critical", 9.8, "vpn.example.gov", "CWE-787", "Upgrade firmware to the vendor's fixed release", "open", 15),
  f(e1.id, "SSH exposed with password authentication", "medium", 5.3, "203.0.113.12", "CWE-307", "Restrict SSH to bastion; key-based auth only", "remediated", 14),
  f(e1.id, "Outdated OpenSSL on mail relay", "high", 7.5, "203.0.113.20", "CWE-1104", "Patch OpenSSL and restart services", "retest", 13),
  f(e1.id, "SNMP public community string", "medium", 5.0, "203.0.113.30", "CWE-798", "Disable SNMPv1/v2c or set strong community", "open", 12),
  f(e2.id, "SQL injection in search parameter", "critical", 9.1, "/api/search?q=", "CWE-89", "Use parameterised queries; add WAF rule", "open", 2),
  f(e2.id, "Stored XSS in feedback form", "high", 7.4, "/feedback", "CWE-79", "Context-aware output encoding; CSP", "open", 2),
  f(e2.id, "Missing security headers", "low", 3.1, "portal.example.gov", "CWE-693", "Add HSTS, CSP, X-Content-Type-Options", "open", 1),
  f(e2.id, "Verbose error messages disclose stack traces", "low", 3.7, "/api/*", "CWE-209", "Return generic errors in production", "open", 1),
  f(e2.id, "IDOR on document download", "high", 8.1, "/documents/{id}", "CWE-639", "Enforce object-level authorization checks", "open", 1),
);

/** Seed sample data into empty tables. With force, insert regardless (used by "Reset demo data" after clearing). */
export function seedDemoData(force = false) {
  if (!force && process.env.RHR_SEED_DEMO === "false") return;
  const count = (t: string) => (force ? 0 : (db.prepare(`SELECT COUNT(*) AS n FROM ${t}`).get() as { n: number }).n);
  db.transaction(() => {
    if (count("risks") === 0) {
      const ins = db.prepare(`INSERT INTO risks (id, title, asset, category, likelihood, impact, owner, status, treatment, due_date, created_at)
        VALUES (@id, @title, @asset, @category, @likelihood, @impact, @owner, @status, @treatment, @dueDate, @createdAt)`);
      for (const r of sample.risks) ins.run({ dueDate: null, ...r });
    }
    if (count("engagements") === 0) {
      const insE = db.prepare(`INSERT INTO engagements (id, name, client, type, scope, status, start_date, end_date, lead, summary)
        VALUES (@id, @name, @client, @type, @scope, @status, @startDate, @endDate, @lead, @summary)`);
      for (const e of sample.engagements) insE.run({ endDate: null, ...e, scope: JSON.stringify(e.scope) });
      const insF = db.prepare(`INSERT INTO findings (id, engagement_id, title, severity, cvss, cwe, affected, status, recommendation, description, evidence, discovered_at)
        VALUES (@id, @engagementId, @title, @severity, @cvss, @cwe, @affected, @status, @recommendation, @description, @evidence, @discoveredAt)`);
      for (const f of sample.findings) insF.run({ cwe: null, ...f });
    }
  })();
}

/** Demo SOC alerts used when no SIEM/EDR MCP connector is configured. */
export function demoAlerts(): SocAlert[] {
  const now = Date.now();
  const mk = (i: number, source: string, sourceName: string, category: SocAlert["category"], title: string, severity: SocAlert["severity"], host: string, mitreTactic: string, status: SocAlert["status"] = "new"): SocAlert => ({
    id: `demo-${i}`, source, sourceName, category, title, severity, host, mitreTactic, status, timestamp: new Date(now - i * 37 * 60_000).toISOString(),
  });
  return [
    mk(1, "demo-edr", "Demo EDR", "edr", "Credential dumping via LSASS access", "critical", "WS-FIN-021", "Credential Access"),
    mk(2, "demo-siem", "Demo SIEM", "siem", "Multiple failed logins followed by success", "high", "DC-01", "Initial Access", "triaging"),
    mk(3, "demo-edr", "Demo EDR", "edr", "Suspicious PowerShell encoded command", "high", "WS-HR-007", "Execution"),
    mk(4, "demo-siem", "Demo SIEM", "siem", "Outbound traffic to known C2 domain", "critical", "SRV-APP-03", "Command and Control", "escalated"),
    mk(5, "demo-siem", "Demo SIEM", "siem", "Admin login outside business hours", "medium", "VPN-GW", "Valid Accounts"),
    mk(6, "demo-edr", "Demo EDR", "edr", "Unsigned binary executed from Temp", "medium", "WS-OPS-112", "Execution", "resolved"),
    mk(7, "demo-siem", "Demo SIEM", "siem", "Firewall policy change", "low", "FW-EDGE-01", "Defense Evasion", "resolved"),
    mk(8, "demo-edr", "Demo EDR", "edr", "Ransomware canary file modified", "critical", "FS-SHARE-02", "Impact", "triaging"),
    mk(9, "demo-siem", "Demo SIEM", "siem", "DNS tunneling pattern detected", "high", "WS-IT-004", "Exfiltration"),
    mk(10, "demo-siem", "Demo SIEM", "siem", "New service installed on server", "low", "SRV-DB-01", "Persistence", "false_positive"),
    mk(11, "demo-edr", "Demo EDR", "edr", "USB mass storage mounted", "info", "WS-FIN-030", "Exfiltration", "resolved"),
    mk(12, "demo-siem", "Demo SIEM", "siem", "Port scan from internal host", "medium", "WS-LAB-09", "Discovery"),
  ];
}

export const riskScore = (r: Pick<Risk, "likelihood" | "impact">) => r.likelihood * r.impact;
export const riskLevel = (score: number) => (score >= 20 ? "critical" : score >= 12 ? "high" : score >= 6 ? "medium" : "low");
