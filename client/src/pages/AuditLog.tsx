import { useState } from "react";
import { Card } from "../components/ui";
import { fmtDate, label, useApi } from "../lib/api";

interface Entry {
  id: number;
  at: string;
  user_email: string | null;
  action: string;
  entity: string | null;
  entity_id: string | null;
  details: string | null;
  ip: string | null;
}

const ALERTING = new Set(["login_failed", "login_locked", "access_denied"]);

export default function AuditLog() {
  const { data = [], reload } = useApi<Entry[]>("/audit?limit=500");
  const [q, setQ] = useState("");
  const rows = data.filter((e) => !q || JSON.stringify(e).toLowerCase().includes(q.toLowerCase()));

  return (
    <>
      <div className="page-head row">
        <div>
          <h1>Audit Log</h1>
          <p className="muted">Sign-ins, failed attempts, denied actions and every change to data, users and connectors.</p>
        </div>
        <button onClick={reload}>Refresh</button>
      </div>
      <div className="filters"><label>Search<input value={q} onChange={(e) => setQ(e.target.value)} placeholder="user, action, id…" /></label></div>
      <Card title={`Latest events (${rows.length})`}>
        <div className="table-wrap">
          <table>
            <thead><tr><th>Time</th><th>User</th><th>Action</th><th>Target</th><th>Details</th><th>IP</th></tr></thead>
            <tbody>
              {rows.map((e) => (
                <tr key={e.id}>
                  <td className="muted small nowrap">{fmtDate(e.at)}</td>
                  <td>{e.user_email ?? "—"}</td>
                  <td>{ALERTING.has(e.action) ? <span className="badge sev-high"><span aria-hidden>◆</span> {label(e.action)}</span> : label(e.action)}</td>
                  <td className="small">{e.entity ? `${e.entity}${e.entity_id ? ` · ${e.entity_id.slice(0, 8)}` : ""}` : "—"}</td>
                  <td className="mono small details">{e.details ?? ""}</td>
                  <td className="mono small">{e.ip ?? "—"}</td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      </Card>
    </>
  );
}
