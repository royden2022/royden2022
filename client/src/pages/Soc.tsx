import { useMemo, useState } from "react";
import { Link } from "react-router-dom";
import { Card, SeverityBars, SevBadge, Stat, StatusPill } from "../components/ui";
import { api, fmtDate, label, SEVERITIES, useApi, type Severity } from "../lib/api";
import { useAuth } from "../lib/auth";
import { AiExplain } from "../components/AiExplain";

const ALERT_STATUS = ["new", "triaging", "escalated", "resolved", "false_positive"];

interface Alert {
  id: string;
  sourceName: string;
  category: "siem" | "edr" | "other";
  title: string;
  severity: Severity;
  host?: string;
  mitreTactic?: string;
  status: string;
  timestamp: string;
}

export default function Soc() {
  const { data, error, reload } = useApi<{ mode: "demo" | "live" | "training"; scenario: string | null; alerts: Alert[] }>("/soc/alerts", 15_000);
  const [sev, setSev] = useState<Severity | "all">("all");
  const [cat, setCat] = useState<"all" | "siem" | "edr">("all");
  const { can } = useAuth();
  const canTriage = can("soc:write");
  const [err, setErr] = useState<string>();
  const triage = (id: string, status: string) =>
    api(`/soc/alerts/${encodeURIComponent(id)}`, { method: "PATCH", body: JSON.stringify({ status }) }).then(reload, (e: Error) => setErr(e.message));
  const alerts = data?.alerts ?? [];
  const filtered = useMemo(() => alerts.filter((a) => (sev === "all" || a.severity === sev) && (cat === "all" || a.category === cat)), [alerts, sev, cat]);
  const counts = (key: (a: Alert) => string) => filtered.reduce<Record<string, number>>((m, a) => ((m[key(a)] = (m[key(a)] ?? 0) + 1), m), {});
  const tactics = Object.entries(counts((a) => a.mitreTactic ?? "Unmapped")).sort((a, b) => b[1] - a[1]);
  const active = filtered.filter((a) => !["resolved", "false_positive"].includes(a.status));

  return (
    <>
      <div className="page-head row">
        <div>
          <h1>SOC Dashboard</h1>
          <p className="muted">Detections aggregated from SIEM and EDR platforms through MCP connectors. Auto-refreshes every 15 s.</p>
        </div>
        <button onClick={reload}>Refresh</button>
      </div>

      {data?.mode === "training" && (
        <div className="banner training">
          Training scenario in progress: <b>{data.scenario}</b>. These alerts are simulated for the exercise. See the <Link to="/training">Training Center</Link>.
        </div>
      )}
      {data?.mode === "demo" && (
        <div className="banner">
          Showing <b>demo data</b> — no SIEM/EDR connector is connected. Configure one on the <Link to="/connectors">Connectors</Link> page.
        </div>
      )}
      {(error || err) && <p className="error">{error ?? err}</p>}

      <div className="filters">
        <label>Severity
          <select value={sev} onChange={(e) => setSev(e.target.value as Severity | "all")}>
            <option value="all">All</option>
            {SEVERITIES.map((s) => <option key={s} value={s}>{label(s)}</option>)}
          </select>
        </label>
        <label>Source type
          <select value={cat} onChange={(e) => setCat(e.target.value as "all" | "siem" | "edr")}>
            <option value="all">All</option><option value="siem">SIEM</option><option value="edr">EDR</option>
          </select>
        </label>
      </div>

      <div className="grid stats">
        <Stat label="Active alerts" value={active.length} />
        <Stat label="Critical (active)" value={active.filter((a) => a.severity === "critical").length} />
        <Stat label="Escalated" value={filtered.filter((a) => a.status === "escalated").length} />
        <Stat label="Affected hosts" value={new Set(active.map((a) => a.host).filter(Boolean)).size} />
      </div>

      <div className="grid two">
        <Card title="Alerts by severity"><SeverityBars counts={counts((a) => a.severity)} /></Card>
        <Card title="MITRE ATT&CK tactics">
          <ul className="kv">
            {tactics.map(([t, n]) => <li key={t}><span>{t}</span><b>{n}</b></li>)}
          </ul>
        </Card>
      </div>

      <Card title={`Alert queue (${filtered.length})`}>
        <div className="table-wrap">
          <table>
            <thead><tr><th>Severity</th><th>Alert</th><th>Source</th><th>Host</th><th>Tactic</th><th>Status</th><th>Time</th></tr></thead>
            <tbody>
              {filtered.map((a) => (
                <tr key={a.id}>
                  <td><SevBadge sev={a.severity} /></td>
                  <td>
                    <div>{a.title}</div>
                    <AiExplain compact kind="alert" id={a.id} alert={{ title: a.title, severity: a.severity, sourceName: a.sourceName, category: a.category, host: a.host, mitreTactic: a.mitreTactic }} />
                  </td>
                  <td><span className="tag">{a.category.toUpperCase()}</span> {a.sourceName}</td>
                  <td className="mono">{a.host ?? "—"}</td>
                  <td>{a.mitreTactic ?? "—"}</td>
                  <td>
                    {canTriage ? (
                      <select value={a.status} onChange={(e) => triage(a.id, e.target.value)} aria-label="Triage status">
                        {ALERT_STATUS.map((s) => <option key={s} value={s}>{label(s)}</option>)}
                      </select>
                    ) : (
                      <StatusPill value={a.status} />
                    )}
                  </td>
                  <td className="muted small">{fmtDate(a.timestamp)}</td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      </Card>
    </>
  );
}
