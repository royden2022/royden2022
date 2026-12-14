import { useState } from "react";
import { Link, useParams } from "react-router-dom";
import { Card } from "../components/ui";
import { CvssCalculator } from "../components/CvssCalculator";
import { api, useApi } from "../lib/api";

type Q =
  | { id: string; type: "choice"; prompt: string; context?: string; options: string[]; points: number }
  | { id: string; type: "rating"; prompt: string; context?: string; points: number }
  | { id: string; type: "cvss"; prompt: string; context?: string; points: number };
interface Ex { id: string; title: string; description: string; minutes: number; maxScore: number; questions: Q[] }
interface Result {
  score: number; maxScore: number; percent: number;
  results: { id: string; result: "correct" | "partial" | "wrong" | "unanswered"; earned: number; points: number; explanation: string; correctAnswer: string; yourAnswer: string }[];
}
type Answer = number | string | { likelihood: number; impact: number };

const LIKELIHOOD = ["Rare", "Unlikely", "Possible", "Likely", "Almost certain"];
const IMPACT = ["Insignificant", "Minor", "Moderate", "Major", "Severe"];
const RESULT_LABEL = { correct: "✓ Correct", partial: "◐ Partly correct", wrong: "✗ Incorrect", unanswered: "– Not answered" };

export default function Exercise() {
  const { id = "" } = useParams();
  const { data: ex, error } = useApi<Ex>(`/training/exercises/${id}`);
  const [answers, setAnswers] = useState<Record<string, Answer>>({});
  const [result, setResult] = useState<Result>();
  const [busy, setBusy] = useState(false);
  const [err, setErr] = useState<string>();
  const [round, setRound] = useState(0);

  if (error) return <p className="error">{error}</p>;
  if (!ex) return <p className="muted">Loading…</p>;
  const answered = ex.questions.filter((q) => answers[q.id] !== undefined).length;
  const set = (qid: string, a: Answer) => setAnswers((s) => ({ ...s, [qid]: a }));

  async function submit() {
    if (answered < ex!.questions.length && !window.confirm(`You answered ${answered} of ${ex!.questions.length} questions. Submit anyway?`)) return;
    setBusy(true);
    try {
      setResult(await api<Result>(`/training/exercises/${id}/attempts`, { method: "POST", body: JSON.stringify({ answers }) }));
      window.scrollTo({ top: 0, behavior: "smooth" });
    } catch (e) {
      setErr((e as Error).message);
    } finally {
      setBusy(false);
    }
  }
  function retry() {
    setResult(undefined);
    setAnswers({});
    setRound((r) => r + 1);
    window.scrollTo({ top: 0 });
  }

  return (
    <>
      <div className="page-head row">
        <div>
          <Link to="/training" className="small">← Training Center</Link>
          <h1>{ex.title}</h1>
          <p className="muted">{ex.description} · {ex.questions.length} questions · about {ex.minutes} minutes · {ex.maxScore} points</p>
        </div>
      </div>

      {result && (
        <Card className="result-card">
          <div className="result-head">
            <div className="result-score">{result.percent}%</div>
            <div>
              <b>{result.score} of {result.maxScore} points</b>
              <p className="muted small">
                {result.percent >= 80 ? "Excellent work." : result.percent >= 50 ? "Good effort. Review the explanations below." : "Keep practising. Read the explanations, then try again."}
              </p>
              <div className="row gap"><button onClick={retry}>Try again</button><Link className="button secondary-link" to="/training">Back to Training Center</Link></div>
            </div>
          </div>
        </Card>
      )}
      {err && <p className="error">{err}</p>}

      {ex.questions.map((q, n) => {
        const r = result?.results.find((x) => x.id === q.id);
        return (
          <Card key={`${round}-${q.id}`} className={`question ${r ? `res-${r.result}` : ""}`} title={<>Question {n + 1} <span className="muted small">· {q.points} pts</span></>}
            actions={r && <span className={`result-tag res-${r.result}`}>{RESULT_LABEL[r.result]} · {r.earned}/{r.points}</span>}>
            <p className="q-prompt">{q.prompt}</p>
            {q.context && <pre className="q-context">{q.context}</pre>}

            {q.type === "choice" && (
              <div className="options" role="radiogroup">
                {q.options.map((o, i) => (
                  <label key={i} className={`option ${answers[q.id] === i ? "on" : ""}`}>
                    <input type="radio" name={`q-${q.id}`} checked={answers[q.id] === i} onChange={() => set(q.id, i)} disabled={!!result} />
                    <span>{o}</span>
                  </label>
                ))}
              </div>
            )}

            {q.type === "rating" && (() => {
              const a = (answers[q.id] as { likelihood: number; impact: number } | undefined) ?? { likelihood: 0, impact: 0 };
              return (
                <div className="form rating">
                  <label>Likelihood
                    <select value={a.likelihood || ""} disabled={!!result} onChange={(e) => set(q.id, { ...a, likelihood: Number(e.target.value) })}>
                      <option value="" disabled>Choose…</option>
                      {LIKELIHOOD.map((t, i) => <option key={t} value={i + 1}>{i + 1} — {t}</option>)}
                    </select>
                  </label>
                  <label>Impact
                    <select value={a.impact || ""} disabled={!!result} onChange={(e) => set(q.id, { ...a, impact: Number(e.target.value) })}>
                      <option value="" disabled>Choose…</option>
                      {IMPACT.map((t, i) => <option key={t} value={i + 1}>{i + 1} — {t}</option>)}
                    </select>
                  </label>
                  {a.likelihood > 0 && a.impact > 0 && <p className="muted small">Risk score: <b>{a.likelihood * a.impact}</b> of 25</p>}
                </div>
              );
            })()}

            {q.type === "cvss" && (
              <fieldset disabled={!!result} className="plain">
                <CvssCalculator name={false} onChange={(vector) => set(q.id, vector)} />
                {answers[q.id] === undefined && !result && <p className="muted small">Change at least one metric to record your answer.</p>}
              </fieldset>
            )}

            {r && (
              <div className="feedback">
                {r.result !== "correct" && <p><span className="muted">Your answer:</span> {r.yourAnswer}</p>}
                <p><span className="muted">Correct answer:</span> <b>{r.correctAnswer}</b></p>
                <p>{r.explanation}</p>
              </div>
            )}
          </Card>
        );
      })}

      {!result && (
        <div className="submit-bar">
          <span className="muted">{answered} of {ex.questions.length} answered</span>
          <button onClick={submit} disabled={busy}>{busy ? "Submitting…" : "Submit answers"}</button>
        </div>
      )}
    </>
  );
}
