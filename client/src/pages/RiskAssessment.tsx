import { useState, type FormEvent } from "react";
import { Card, SevBadge, StatusPill } from "../components/ui";
import { api, label, useApi, type Severity } from "../lib/api";
import { useAuth } from "../lib/auth";
import { AiExplain } from "../components/AiExplain";

interface Risk {
  id: string;
  title: string;
  asset: string;
  category: string;
  likelihood: number;
  impact: number;
  owner: string;
  status: string;
  treatment: string;
  score: number;
  level: Severity;
}

const LIKELIHOOD = ["Rare", "Unlikely", "Possible", "Likely", "Almost certain"];
const IMPACT = ["Insignificant", "Minor", "Moderate", "Major", "Severe"];
const levelOf = (s: number): Severity => (s >= 20 ? "critical" : s >= 12 ? "high" : s >= 6 ? "medium" : "low");
const CATEGORIES = ["Access Control", "Vulnerability Management", "Data Protection", "Business Continuity", "Cryptography", "Endpoint Security", "Human Factor", "Third-Party Risk", "Configuration", "Physical Security", "Compliance"];

export default function RiskAssessment() {
  const { data: risks = [], reload } = useApi<Risk[]>("/risks");
  const { can } = useAuth();
  const canEdit = can("risk:write");
  const [err, setErr] = useState<string>();
  const [cell, setCell] = useState<{ l: number; i: number }>();
  const [hover, setHover] = useState<{ l: number; i: number }>();
  const [showForm, setShowForm] = useState(false);
  const open = risks.filter((r) => r.status !== "closed");
  const visible = cell ? risks.filter((r) => r.likelihood === cell.l && r.impact === cell.i) : risks;

  async function submit(e: FormEvent<HTMLFormElement>) {
    e.preventDefault();
    try {
      await api("/risks", { method: "POST", body: JSON.stringify(Object.fromEntries(new FormData(e.currentTarget))) });
      setShowForm(false);
      setErr(undefined);
    } catch (ex) {
      return setErr((ex as Error).message);
    }
    reload();
  }
  async function setStatus(id: string, status: string) {
    await api(`/risks/${id}`, { method: "PATCH", body: JSON.stringify({ status }) }).catch((ex: Error) => setErr(ex.message));
    reload();
  }

  return (
    <>
      <div className="page-head row">
        <div>
          <h1>Risk Assessment</h1>
          <p className="muted">Risk register scored on a 5×5 likelihood × impact matrix (ISO 27005 / NIST SP 800-30 style).</p>
        </div>
        {canEdit && <button onClick={() => setShowForm((s) => !s)}>{showForm ? "Cancel" : "+ New risk"}</button>}
      </div>
      {err && <p className="error" role="alert">{err}</p>}

      {showForm && (
        <Card title="Register a risk">
          <form className="form" onSubmit={submit}>
            <label>Title<input name="title" required minLength={3} /></label>
            <label>Asset<input name="asset" required /></label>
            <label>Category<select name="category">{CATEGORIES.map((c) => <option key={c}>{c}</option>)}</select></label>
            <label>Owner<input name="owner" required /></label>
            <label>Likelihood<select name="likelihood" defaultValue={3}>{LIKELIHOOD.map((t, i) => <option key={t} value={i + 1}>{i + 1} — {t}</option>)}</select></label>
            <label>Impact<select name="impact" defaultValue={3}>{IMPACT.map((t, i) => <option key={t} value={i + 1}>{i + 1} — {t}</option>)}</select></label>
            <label className="wide">Treatment plan<textarea name="treatment" rows={2} /></label>
            <label>Due date<input type="date" name="dueDate" /></label>
            <div className="wide"><button type="submit">Save risk</button></div>
          </form>
        </Card>
      )}

      <div className="grid two-1">
        <Card title="Heat map — open risks" actions={cell && <button className="link" onClick={() => setCell(undefined)}>Clear filter</button>}>
          <div className="heatmap">
            <div className="hm-ylabel">Likelihood</div>
            <div className="hm-grid">
              {[5, 4, 3, 2, 1].map((l) => (
                <div className="hm-row" key={l}>
                  <span className="hm-axis" title={LIKELIHOOD[l - 1]}>{l}</span>
                  {[1, 2, 3, 4, 5].map((i) => {
                    const n = open.filter((r) => r.likelihood === l && r.impact === i).length;
                    const selected = cell?.l === l && cell?.i === i;
                    return (
                      <button
                        key={i}
                        className={`hm-cell lvl-${levelOf(l * i)} ${selected ? "selected" : ""}`}
                        onClick={() => setCell(selected ? undefined : { l, i })}
                        onMouseEnter={() => setHover({ l, i })}
                        onMouseLeave={() => setHover(undefined)}
                        aria-label={`Likelihood ${l}, impact ${i}: ${n} risks`}
                      >
                        {n > 0 ? n : ""}
                        {hover?.l === l && hover?.i === i && (
                          <span className="tooltip">
                            {LIKELIHOOD[l - 1]} × {IMPACT[i - 1]}<br />Score {l * i} · {label(levelOf(l * i))} · <b>{n}</b> open
                          </span>
                        )}
                      </button>
                    );
                  })}
                </div>
              ))}
              <div className="hm-row">
                <span className="hm-axis" />
                {[1, 2, 3, 4, 5].map((i) => <span key={i} className="hm-axis" title={IMPACT[i - 1]}>{i}</span>)}
              </div>
              <div className="hm-xlabel">Impact</div>
            </div>
          </div>
          <div className="legend">
            {(["low", "medium", "high", "critical"] as Severity[]).map((s) => <SevBadge key={s} sev={s} />)}
          </div>
        </Card>

        <Card title="Treatment status">
          <ul className="kv">
            {["open", "mitigating", "accepted", "closed"].map((s) => (
              <li key={s}><StatusPill value={s} /><b>{risks.filter((r) => r.status === s).length}</b></li>
            ))}
          </ul>
        </Card>
      </div>

      <Card title={cell ? `Risks at likelihood ${cell.l} × impact ${cell.i}` : "Risk register"}>
        <div className="table-wrap">
          <table>
            <thead>
              <tr><th>Risk</th><th>Asset</th><th>Category</th><th>L</th><th>I</th><th>Score</th><th>Rating</th><th>Owner</th><th>Status</th></tr>
            </thead>
            <tbody>
              {visible.map((r) => (
                <tr key={r.id}>
                  <td><div>{r.title}</div><div className="muted small">{r.treatment}</div><AiExplain compact kind="risk" id={r.id} /></td>
                  <td>{r.asset}</td>
                  <td>{r.category}</td>
                  <td className="num">{r.likelihood}</td>
                  <td className="num">{r.impact}</td>
                  <td className="num"><b>{r.score}</b></td>
                  <td><SevBadge sev={r.level} /></td>
                  <td>{r.owner}</td>
                  <td>
                    {canEdit ? (
                      <select value={r.status} onChange={(e) => setStatus(r.id, e.target.value)} aria-label="Status">
                        {["open", "mitigating", "accepted", "closed"].map((s) => <option key={s} value={s}>{label(s)}</option>)}
                      </select>
                    ) : (
                      <StatusPill value={r.status} />
                    )}
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      </Card>
    </>
  );
}
