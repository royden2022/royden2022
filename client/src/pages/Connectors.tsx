import { Card, StatusPill } from "../components/ui";
import { api, fmtDate, useApi } from "../lib/api";
import { useAuth } from "../lib/auth";

interface Connector {
  id: string;
  name: string;
  vendor?: string;
  category: "siem" | "edr" | "other";
  transport: "stdio" | "http";
  enabled: boolean;
  state: string;
  error?: string;
  tools: { name: string; description?: string }[];
  lastSync?: string;
}

export default function Connectors() {
  const { data = [], reload } = useApi<Connector[]>("/connectors");
  const { can } = useAuth();
  const reconnect = async (id: string) => {
    await api(`/connectors/${id}/reconnect`, { method: "POST" });
    reload();
  };

  return (
    <>
      <div className="page-head">
        <h1>MCP Connectors</h1>
        <p className="muted">
          SIEM and EDR platforms are integrated through the Model Context Protocol. Each connector is an MCP server; RHR SECURITY PLUS connects as the
          client, discovers its tools and pulls alerts into the SOC dashboard.
        </p>
      </div>

      {data.length === 0 && (
        <Card title="No connectors configured">
          <ol className="steps">
            <li>Copy <code>server/connectors.example.json</code> to <code>server/connectors.json</code>.</li>
            <li>Enable the connectors you use (Splunk, Wazuh, Elastic, Sentinel, CrowdStrike, Defender, SentinelOne…) and point each at its MCP server.</li>
            <li>Keep secrets in environment variables and reference them as <code>{"${VAR_NAME}"}</code>.</li>
            <li>Map the tool that returns alerts under <code>tools.alerts</code>, then restart the API.</li>
          </ol>
          <p className="muted small">The bundled <code>mock-siem</code> connector lets you test the full pipeline locally.</p>
        </Card>
      )}

      <div className="grid two">
        {data.map((c) => (
          <Card key={c.id} title={<>{c.name} <span className="tag">{c.category.toUpperCase()}</span></>} actions={<StatusPill value={c.state} />}>
            <ul className="kv">
              <li><span>Vendor</span><b>{c.vendor ?? "—"}</b></li>
              <li><span>Transport</span><b>{c.transport}</b></li>
              <li><span>Last sync</span><b>{fmtDate(c.lastSync)}</b></li>
            </ul>
            {c.error && <p className="error small">{c.error}</p>}
            {c.tools.length > 0 && (
              <details>
                <summary>{c.tools.length} tools exposed</summary>
                <ul className="tools">
                  {c.tools.map((t) => <li key={t.name}><code>{t.name}</code> <span className="muted small">{t.description}</span></li>)}
                </ul>
              </details>
            )}
            {c.enabled && can("connectors:manage") && <button className="secondary" onClick={() => reconnect(c.id)}>Reconnect</button>}
          </Card>
        ))}
      </div>
    </>
  );
}
