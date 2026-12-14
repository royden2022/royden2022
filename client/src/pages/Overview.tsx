import { Link } from "react-router-dom";
import { Card, SeverityBars, Stat } from "../components/ui";
import { useApi } from "../lib/api";

interface OverviewData {
  risk: { open: number; byLevel: Record<string, number> };
  soc: { mode: "demo" | "live" | "training"; scenario: string | null; activeAlerts: number; bySeverity: Record<string, number>; connectors: { id: string; name: string; category: string; state: string }[] };
  vapt: { activeEngagements: number; openFindings: number; bySeverity: Record<string, number> };
}

export default function Overview() {
  const { data, error } = useApi<OverviewData>("/overview", 30_000);
  if (error) return <p className="error">Failed to load: {error}</p>;
  if (!data) return <p className="muted">Loading…</p>;
  const connected = data.soc.connectors.filter((c) => c.state === "connected").length;

  return (
    <>
      <div className="page-head">
        <h1>Security Posture Overview</h1>
        <p className="muted">Consolidated view across Risk Assessment, Security Operations and VAPT services.</p>
      </div>

      <div className="grid stats">
        <Stat label="Open risks" value={data.risk.open} sub={`${(data.risk.byLevel.critical ?? 0) + (data.risk.byLevel.high ?? 0)} high or critical`} />
        <Stat label="Active SOC alerts" value={data.soc.activeAlerts} sub={data.soc.mode === "training" ? `Training: ${data.soc.scenario}` : data.soc.mode === "demo" ? "Demo data — no live connectors" : `${connected} connector(s) live`} />
        <Stat label="Active engagements" value={data.vapt.activeEngagements} sub="VAPT & penetration tests" />
        <Stat label="Open findings" value={data.vapt.openFindings} sub={`${data.vapt.bySeverity.critical ?? 0} critical`} />
      </div>

      <div className="grid three">
        <Card title="Risk Assessment" actions={<Link to="/risk">Open →</Link>}>
          <p className="muted small">Open risks by rating (likelihood × impact)</p>
          <SeverityBars counts={data.risk.byLevel} levels={["critical", "high", "medium", "low"]} />
        </Card>
        <Card title="SOC Dashboard" actions={<Link to="/soc">Open →</Link>}>
          <p className="muted small">Alerts by severity, all sources</p>
          <SeverityBars counts={data.soc.bySeverity} />
        </Card>
        <Card title="VAPT & Pen Testing" actions={<Link to="/vapt">Open →</Link>}>
          <p className="muted small">Open findings by severity</p>
          <SeverityBars counts={data.vapt.bySeverity} />
        </Card>
      </div>
    </>
  );
}
