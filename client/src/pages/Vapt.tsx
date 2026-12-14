import { Fragment, useState, type FormEvent } from "react";
import { Card, SeverityBars, SevBadge, StatusPill } from "../components/ui";
import { api, fmtDate, label, SEVERITIES, useApi, type Severity } from "../lib/api";
import { useAuth } from "../lib/auth";
import { CvssCalculator } from "../components/CvssCalculator";
import { AiExplain } from "../components/AiExplain";

interface Engagement {
  id: string;
  name: string;
  client: string;
  type: string;
  scope: string[];
  status: string;
  startDate: string;
  endDate?: string;
  lead: string;
  summary: string;
  findingCount: number;
  bySeverity: Record<string, number>;
}
interface Finding {
  id: string;
  engagementId: string;
  title: string;
  severity: Severity;
  cvss: number;
  cvssVector?: string;
  cwe?: string;
  affected: string;
  status: string;
  recommendation: string;
  description: string;
  evidence: string;
  discoveredAt: string;
}

const TYPES = ["vulnerability_assessment", "penetration_test", "web_app", "network", "cloud", "red_team"];
const FINDING_STATUS = ["open", "retest", "remediated", "risk_accepted"];
const sevFromCvss = (c: number): Severity => (c >= 9 ? "critical" : c >= 7 ? "high" : c >= 4 ? "medium" : c > 0 ? "low" : "info");

export default function Vapt() {
  const { data: engagements = [], reload: reloadE } = useApi<Engagement[]>("/engagements");
  const [selected, setSelected] = useState<string>();
  const { data: findings = [], reload: reloadF } = useApi<Finding[]>(selected ? `/findings?engagementId=${selected}` : "/findings");
  const [form, setForm] = useState<"engagement" | "finding">();
  const { can } = useAuth();
  const canEdit = can("vapt:write");
  const [err, setErr] = useState<string>();
  const guard = (p: Promise<unknown>) => p.then(() => (setErr(undefined), true), (ex: Error) => (setErr(ex.message), false));
  const current = engagements.find((e) => e.id === selected);
  const [expanded, setExpanded] = useState<string>();
  const openCounts = findings.filter((f) => f.status !== "remediated").reduce<Record<string, number>>((m, f) => ((m[f.severity] = (m[f.severity] ?? 0) + 1), m), {});

  async function addEngagement(e: FormEvent<HTMLFormElement>) {
    e.preventDefault();
    const fd = Object.fromEntries(new FormData(e.currentTarget)) as Record<string, string>;
    if (!(await guard(api("/engagements", { method: "POST", body: JSON.stringify({ ...fd, scope: fd.scope.split(/[\n,]/).map((s) => s.trim()).filter(Boolean) }) })))) return;
    setForm(undefined);
    reloadE();
  }
  async function addFinding(e: FormEvent<HTMLFormElement>) {
    e.preventDefault();
    const fd = Object.fromEntries(new FormData(e.currentTarget)) as Record<string, string>;
    if (!(await guard(api(`/engagements/${selected}/findings`, { method: "POST", body: JSON.stringify({ ...fd, severity: sevFromCvss(Number(fd.cvss)) }) })))) return;
    setForm(undefined);
    reloadF();
    reloadE();
  }
  async function saveEngagement(id: string, body: Partial<Engagement>) {
    if (await guard(api(`/engagements/${id}`, { method: "PATCH", body: JSON.stringify(body) }))) reloadE();
  }
  async function saveFinding(e: FormEvent<HTMLFormElement>, id: string) {
    e.preventDefault();
    if (await guard(api(`/findings/${id}`, { method: "PATCH", body: JSON.stringify(Object.fromEntries(new FormData(e.currentTarget))) }))) reloadF();
  }
  async function setStatus(id: string, status: string) {
    await guard(api(`/findings/${id}`, { method: "PATCH", body: JSON.stringify({ status }) }));
    reloadF();
  }

  return (
    <>
      <div className="page-head row">
        <div>
          <h1>VAPT &amp; Penetration Testing</h1>
          <p className="muted">Engagement tracking and findings management, rated with CVSS v3.1 severity bands.</p>
        </div>
        {canEdit && <div className="row gap">
          {selected && <button className="secondary" onClick={() => setForm(form === "finding" ? undefined : "finding")}>+ Finding</button>}
          <button onClick={() => setForm(form === "engagement" ? undefined : "engagement")}>+ Engagement</button>
        </div>}
      </div>
      {err && <p className="error" role="alert">{err}</p>}

      {form === "engagement" && (
        <Card title="New engagement">
          <form className="form" onSubmit={addEngagement}>
            <label>Name<input name="name" required minLength={3} /></label>
            <label>Client / agency<input name="client" required /></label>
            <label>Type<select name="type">{TYPES.map((t) => <option key={t} value={t}>{label(t)}</option>)}</select></label>
            <label>Lead tester<input name="lead" required /></label>
            <label>Start date<input type="date" name="startDate" required /></label>
            <label>End date<input type="date" name="endDate" /></label>
            <label className="wide">Scope (one target per line — only systems you are authorized to test)<textarea name="scope" rows={3} /></label>
            <div className="wide"><button type="submit">Create engagement</button></div>
          </form>
        </Card>
      )}
      {form === "finding" && current && (
        <Card title={`New finding — ${current.name}`}>
          <form className="form" onSubmit={addFinding}>
            <label className="wide">Title<input name="title" required minLength={3} /></label>
            <div className="wide">
              <div className="field-label">CVSS v3.1 base score — choose each metric; the score and severity are calculated for you</div>
              <CvssCalculator />
            </div>
            <label>CWE<input name="cwe" placeholder="CWE-79" /></label>
            <label className="wide">Affected asset / endpoint<input name="affected" required /></label>
            <label className="wide">Description and impact<textarea name="description" rows={3} /></label>
            <label className="wide">Evidence / steps to reproduce<textarea name="evidence" rows={4} className="mono" /></label>
            <label className="wide">Recommendation<textarea name="recommendation" rows={2} /></label>
            <div className="wide"><button type="submit">Add finding</button></div>
          </form>
        </Card>
      )}

      <div className="grid two-1">
        <Card title="Engagements">
          <div className="eng-list">
            {engagements.map((e) => (
              <button key={e.id} className={`eng ${selected === e.id ? "selected" : ""}`} onClick={() => setSelected(selected === e.id ? undefined : e.id)}>
                <div className="row between">
                  <b>{e.name}</b>
                  <StatusPill value={e.status} />
                </div>
                <div className="muted small">
                  {label(e.type)} · {e.client} · Lead: {e.lead} · {fmtDate(e.startDate).split(",")[0]}
                </div>
                <div className="muted small mono">{e.scope.join(", ")}</div>
                <div className="sev-inline">
                  {SEVERITIES.filter((s) => e.bySeverity[s]).map((s) => <span key={s}><SevBadge sev={s} /> {e.bySeverity[s]}</span>)}
                  {e.findingCount === 0 && <span className="muted small">No findings yet</span>}
                </div>
              </button>
            ))}
          </div>
        </Card>
        <Card title={current ? "Open findings — selected" : "Open findings — all engagements"}>
          <SeverityBars counts={openCounts} />
        </Card>
      </div>

      {current && (
        <Card
          title={`Report — ${current.name}`}
          actions={
            <a className="button" href={`/api/engagements/${current.id}/report.pdf`} download>
              ⤓ Download PDF report
            </a>
          }
        >
          <p className="muted small">
            The PDF includes a cover page, executive summary, scope and methodology, a findings summary, detailed findings with evidence, and
            severity definitions. It is marked confidential, and each download is recorded in the audit log.
          </p>
          {canEdit ? (
            <form className="form" key={current.id} onSubmit={(e) => {
              e.preventDefault();
              const fd = Object.fromEntries(new FormData(e.currentTarget)) as Record<string, string>;
              saveEngagement(current.id, { summary: fd.summary, status: fd.status, endDate: fd.endDate || undefined });
            }}>
              <label>Engagement status
                <select name="status" defaultValue={current.status}>
                  {["planning", "in_progress", "reporting", "completed"].map((s) => <option key={s} value={s}>{label(s)}</option>)}
                </select>
              </label>
              <label>End date<input type="date" name="endDate" defaultValue={current.endDate?.slice(0, 10)} /></label>
              <label className="wide">Executive summary (left blank, the report writes one from the findings)
                <textarea name="summary" rows={4} defaultValue={current.summary} placeholder="Overall conclusion for management: what was tested, the most important risks, and what to do first." />
              </label>
              <div className="wide"><button type="submit" className="secondary">Save report details</button></div>
            </form>
          ) : (
            current.summary && <p className="prewrap">{current.summary}</p>
          )}
        </Card>
      )}

      <Card title={`Findings ${current ? `— ${current.name}` : ""} (${findings.length})`}>
        <div className="table-wrap">
          <table>
            <thead><tr><th>Severity</th><th>CVSS</th><th>Finding</th><th>Affected</th><th>CWE</th><th>Status</th><th /></tr></thead>
            <tbody>
              {findings.map((f) => (
                <Fragment key={f.id}>
                <tr>
                  <td><SevBadge sev={f.severity} /></td>
                  <td className="num" title={f.cvssVector ?? "No vector recorded"}><b>{f.cvss.toFixed(1)}</b></td>
                  <td><div>{f.title}</div><div className="muted small">{f.recommendation}</div></td>
                  <td className="mono">{f.affected}</td>
                  <td>{f.cwe ?? "—"}</td>
                  <td>
                    {canEdit ? (
                      <select value={f.status} onChange={(e) => setStatus(f.id, e.target.value)} aria-label="Status">
                        {FINDING_STATUS.map((s) => <option key={s} value={s}>{label(s)}</option>)}
                      </select>
                    ) : (
                      <StatusPill value={f.status} />
                    )}
                  </td>
                  <td>
                    <button className="link small" onClick={() => setExpanded(expanded === f.id ? undefined : f.id)} aria-expanded={expanded === f.id}>
                      {expanded === f.id ? "Hide" : "Details"}
                    </button>
                  </td>
                </tr>
                {expanded === f.id && (
                  <tr className="detail-row">
                    <td colSpan={7}>
                      <AiExplain kind="finding" id={f.id} />
                      {f.cvssVector && <p className="small"><span className="muted">CVSS vector:</span> <code>{f.cvssVector}</code></p>}
                      {canEdit ? (
                        <form className="form" onSubmit={(e) => saveFinding(e, f.id)}>
                          <label className="wide">Description and impact<textarea name="description" rows={3} defaultValue={f.description} /></label>
                          <label className="wide">Evidence / steps to reproduce<textarea name="evidence" rows={4} className="mono" defaultValue={f.evidence} /></label>
                          <label className="wide">Recommendation<textarea name="recommendation" rows={2} defaultValue={f.recommendation} /></label>
                          <div className="wide"><button type="submit" className="secondary sm">Save finding</button></div>
                        </form>
                      ) : (
                        <div className="finding-detail">
                          <h3>Description</h3><p className="prewrap">{f.description || "—"}</p>
                          <h3>Evidence</h3><pre>{f.evidence || "—"}</pre>
                          <h3>Recommendation</h3><p className="prewrap">{f.recommendation || "—"}</p>
                        </div>
                      )}
                    </td>
                  </tr>
                )}
                </Fragment>
              ))}
            </tbody>
          </table>
        </div>
      </Card>
    </>
  );
}
