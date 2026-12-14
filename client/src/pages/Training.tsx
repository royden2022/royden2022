import { useState } from "react";
import { Link } from "react-router-dom";
import { Card } from "../components/ui";
import { api, fmtDate, label, useApi } from "../lib/api";
import { ROLE_LABELS, useAuth, type Role } from "../lib/auth";

interface ScenarioInfo {
  id: string; title: string; difficulty: string; summary: string; briefing: string; objectives: string[];
  exerciseId: string; alerts: number; risks: number; findings: number;
}
interface ExerciseInfo { id: string; scenarioId: string; title: string; description: string; minutes: number; questions: number; maxScore: number; myBest: number | null; myAttempts: number }
interface Board {
  exercises: { id: string; title: string }[];
  detailed: boolean;
  rows: { userId: string; name: string; role: Role; total: number; possible: number; attempts: number; completed: number; last: string; percentOfAll: number; exercises: Record<string, number> }[];
}

export default function Training() {
  const { can, user } = useAuth();
  const manage = can("training:manage");
  const { data: sc, reload: reloadSc } = useApi<{ active: string | null; scenarios: ScenarioInfo[] }>("/training/scenarios");
  const { data: exercises = [] } = useApi<ExerciseInfo[]>("/training/exercises");
  const { data: board } = useApi<Board>("/training/leaderboard", 20_000);
  const [msg, setMsg] = useState<{ ok: boolean; text: string }>();
  const active = sc?.scenarios.find((s) => s.id === sc.active);

  async function act(path: string, confirmText: string, ok: string) {
    if (!window.confirm(confirmText)) return;
    try {
      await api(path, { method: "POST" });
      setMsg({ ok: true, text: ok });
      reloadSc();
    } catch (e) {
      setMsg({ ok: false, text: (e as Error).message });
    }
  }

  return (
    <>
      <div className="page-head row">
        <div>
          <h1>Training Center</h1>
          <p className="muted">Hands-on cybersecurity scenarios with scored exercises. Load a scenario to fill the dashboards with a realistic incident, then work through its exercise.</p>
        </div>
        {manage && (
          <button className="secondary" onClick={() => act("/training/reset", "Reset all risks, VAPT data and alerts to the default sample data? Users, the audit log and exercise results are kept.", "Demo data reset to the default sample.")}>
            ↺ Reset demo data
          </button>
        )}
      </div>
      {msg && <p className={msg.ok ? "success" : "error"} role="status">{msg.text}</p>}

      <div className={`banner ${active ? "training" : ""}`}>
        {active ? (
          <>Active scenario: <b>{active.title}</b>. The SOC, Risk and VAPT dashboards now show this incident.</>
        ) : (
          <>No scenario loaded: dashboards show the default sample data.{manage ? " Load a scenario below to start a session." : " Your instructor will load a scenario when the session starts."}</>
        )}
      </div>

      <div className="grid three">
        {sc?.scenarios.map((s) => {
          const ex = exercises.find((e) => e.id === s.exerciseId);
          return (
            <Card key={s.id} className={`scenario ${sc.active === s.id ? "active" : ""}`} title={s.title} actions={<span className={`pill diff-${s.difficulty.toLowerCase()}`}>{s.difficulty}</span>}>
              <p>{s.summary}</p>
              <p className="muted small">Loads {s.alerts} SOC alerts, {s.risks} risks{s.findings ? `, ${s.findings} pentest findings` : ""}.</p>
              <details>
                <summary>Briefing and objectives</summary>
                <p className="prewrap small">{s.briefing}</p>
                <ul className="small">{s.objectives.map((o) => <li key={o}>{o}</li>)}</ul>
              </details>
              <div className="row gap wrap">
                {manage && (
                  <button className={sc.active === s.id ? "secondary" : ""} onClick={() => act(`/training/scenarios/${s.id}/load`, `Load "${s.title}"? This replaces the current risks, VAPT data and alerts for everyone.`, `Loaded "${s.title}".`)}>
                    {sc.active === s.id ? "Reload scenario" : "Load scenario"}
                  </button>
                )}
                {ex && <Link className="button secondary-link" to={`/training/${ex.id}`}>Start exercise →</Link>}
              </div>
            </Card>
          );
        })}
      </div>

      <Card title="Exercises">
        <div className="table-wrap">
          <table>
            <thead><tr><th>Exercise</th><th>Questions</th><th>Time</th><th>Your best</th><th>Attempts</th><th /></tr></thead>
            <tbody>
              {exercises.map((e) => (
                <tr key={e.id}>
                  <td><div>{e.title}</div><div className="muted small">{e.description}</div></td>
                  <td className="num">{e.questions}</td>
                  <td className="nowrap">~{e.minutes} min</td>
                  <td>{e.myBest === null ? <span className="muted">—</span> : <b>{e.myBest}%</b>}</td>
                  <td className="num">{e.myAttempts}</td>
                  <td className="actions"><Link className="button" to={`/training/${e.id}`}>{e.myAttempts ? "Try again" : "Start"}</Link></td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      </Card>

      <Card title="Leaderboard" actions={<span className="muted small">Best attempt per exercise · updates every 20 s</span>}>
        {!board?.rows.length ? (
          <p className="muted">No results yet. Complete an exercise to appear here.</p>
        ) : (
          <div className="table-wrap">
            <table>
              <thead>
                <tr>
                  <th>#</th><th>Name</th><th>Role</th><th>Score</th><th>Overall</th><th>Completed</th>
                  {board.detailed && board.exercises.map((e) => <th key={e.id} title={e.title}>{e.title.split(/[:(]/)[0].slice(0, 18)}</th>)}
                  <th>Last activity</th>
                </tr>
              </thead>
              <tbody>
                {board.rows.map((r, i) => (
                  <tr key={r.userId} className={r.userId === user?.id ? "me" : ""}>
                    <td className="num">{i + 1}</td>
                    <td>{r.name}{r.userId === user?.id && <span className="muted small"> (you)</span>}</td>
                    <td className="small">{ROLE_LABELS[r.role] ?? label(r.role)}</td>
                    <td className="num"><b>{r.total}</b></td>
                    <td>
                      <div className="progress" aria-label={`${r.percentOfAll}% of all available points`}><span style={{ width: `${r.percentOfAll}%` }} /></div>
                      <span className="small">{r.percentOfAll}%</span>
                    </td>
                    <td className="num">{r.completed}/{board.exercises.length}</td>
                    {board.detailed && board.exercises.map((e) => <td key={e.id} className="num">{r.exercises[e.id] !== undefined ? `${r.exercises[e.id]}%` : "—"}</td>)}
                    <td className="muted small nowrap">{fmtDate(r.last)}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </Card>
      {!manage && <p className="muted small">Instructors can see each person's result per exercise.</p>}
    </>
  );
}
