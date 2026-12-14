import { randomUUID } from "node:crypto";
import { db, getSetting, now, setSetting } from "../data/db.js";
import { seedDemoData } from "../data/seed.js";
import { scoreVector } from "../cvss.js";
import { EXERCISES, scenarioById, type Exercise, type Question } from "./content.js";

const ACTIVE_KEY = "active_scenario";

export const activeScenarioId = () => getSetting(ACTIVE_KEY) ?? null;

/** Remove all working data (risks, VAPT, alert triage, scenario alerts). Users, audit log and exercise results are kept. */
function clearWorkingData() {
  db.exec("DELETE FROM findings; DELETE FROM engagements; DELETE FROM risks; DELETE FROM alert_triage; DELETE FROM training_alerts;");
}

/** Replace the working data with the default sample data. */
export function resetDemoData() {
  db.transaction(() => {
    clearWorkingData();
    setSetting(ACTIVE_KEY, null);
  })();
  seedDemoData(true);
}

/** Replace the working data with a scenario's alerts, risks and engagement. */
export function loadScenario(id: string, createdBy: string) {
  const sc = scenarioById(id);
  if (!sc) throw new Error(`Unknown scenario ${id}`);
  const t = Date.now();
  const iso = (minutesAgo: number) => new Date(t - minutesAgo * 60_000).toISOString();
  const day = (daysAgo: number) => new Date(t - daysAgo * 86_400_000).toISOString().slice(0, 10);

  db.transaction(() => {
    clearWorkingData();
    const insA = db.prepare(`INSERT INTO training_alerts (id, source_name, category, title, severity, host, user, mitre_tactic, status, timestamp)
      VALUES (?,?,?,?,?,?,?,?, 'new', ?)`);
    // Fresh IDs per load so triage from a previous class never carries over.
    const batch = randomUUID().slice(0, 8);
    sc.alerts.forEach((a, i) => insA.run(`trn-${batch}-${i}`, a.sourceName, a.category, a.title, a.severity, a.host ?? null, a.user ?? null, a.mitreTactic ?? null, iso(a.minutesAgo)));

    const insR = db.prepare(`INSERT INTO risks (id, title, asset, category, likelihood, impact, owner, status, treatment, created_at, created_by)
      VALUES (?,?,?,?,?,?,?, 'open', ?, ?, ?)`);
    for (const r of sc.risks) insR.run(randomUUID(), r.title, r.asset, r.category, r.likelihood, r.impact, r.owner, r.treatment, now(), createdBy);

    if (sc.engagement) {
      const { findings, ...e } = sc.engagement;
      const eid = randomUUID();
      db.prepare(`INSERT INTO engagements (id, name, client, type, scope, status, start_date, lead, summary, created_by) VALUES (?,?,?,?,?,?,?,?,?,?)`)
        .run(eid, e.name, e.client, e.type, JSON.stringify(e.scope), e.status, day(5), e.lead, e.summary, createdBy);
      const insF = db.prepare(`INSERT INTO findings (id, engagement_id, title, severity, cvss, cvss_vector, cwe, affected, status, recommendation, description, evidence, discovered_at, created_by)
        VALUES (?,?,?,?,?,?,?,?, 'open', ?,?,?,?,?)`);
      for (const f of findings) {
        const s = scoreVector(f.cvssVector);
        if (!s) throw new Error(`Bad CVSS vector in scenario ${id}: ${f.cvssVector}`);
        insF.run(randomUUID(), eid, f.title, s.severity, s.score, s.vector, f.cwe, f.affected, f.recommendation, f.description, f.evidence, iso(60 * 24), createdBy);
      }
    }
    setSetting(ACTIVE_KEY, sc.id);
  })();
  return sc;
}

// =====================================================================
// Exercises
// =====================================================================

/** The exercise as sent to trainees: no answers or explanations. */
export function publicExercise(ex: Exercise) {
  return {
    ...ex,
    questions: ex.questions.map((q) => {
      const { answer: _a, explanation: _e, ...rest } = q as Question & { options?: string[] };
      return rest;
    }),
    maxScore: ex.questions.reduce((s, q) => s + q.points, 0),
  };
}

export type Answer = number | string | { likelihood: number; impact: number } | null | undefined;
export interface QuestionResult {
  id: string;
  result: "correct" | "partial" | "wrong" | "unanswered";
  earned: number;
  points: number;
  explanation: string;
  correctAnswer: string;
  yourAnswer: string;
}

function scoreQuestion(q: Question, a: Answer): QuestionResult {
  const base = { id: q.id, points: q.points, explanation: q.explanation };
  const done = (result: QuestionResult["result"], earned: number, correctAnswer: string, yourAnswer: string): QuestionResult => ({ ...base, result, earned, correctAnswer, yourAnswer });

  if (q.type === "choice") {
    const correct = q.options[q.answer];
    if (typeof a !== "number" || !q.options[a]) return done("unanswered", 0, correct, "-");
    return a === q.answer ? done("correct", q.points, correct, q.options[a]) : done("wrong", 0, correct, q.options[a]);
  }

  if (q.type === "rating") {
    const correct = `Likelihood ${q.answer.likelihood} × Impact ${q.answer.impact} = ${q.answer.likelihood * q.answer.impact}`;
    if (!a || typeof a !== "object") return done("unanswered", 0, correct, "-");
    const l = Number(a.likelihood), i = Number(a.impact);
    if (![l, i].every((n) => Number.isInteger(n) && n >= 1 && n <= 5)) return done("unanswered", 0, correct, "-");
    const yours = `Likelihood ${l} × Impact ${i} = ${l * i}`;
    if (l === q.answer.likelihood && i === q.answer.impact) return done("correct", q.points, correct, yours);
    // Within one step on both axes earns half credit: rating is a judgement, near-misses are reasonable.
    if (Math.abs(l - q.answer.likelihood) <= 1 && Math.abs(i - q.answer.impact) <= 1) return done("partial", Math.round(q.points / 2), correct, yours);
    return done("wrong", 0, correct, yours);
  }

  // cvss
  const target = scoreVector(q.answer)!;
  const correct = `${target.vector} (${target.score.toFixed(1)} ${target.severity})`;
  const mine = typeof a === "string" ? scoreVector(a) : null;
  if (!mine) return done("unanswered", 0, correct, "-");
  const yours = `${mine.vector} (${mine.score.toFixed(1)} ${mine.severity})`;
  // Full credit for the exact vector, or a score within 0.5 in the same severity band.
  if (mine.vector === target.vector || (Math.abs(mine.score - target.score) <= 0.5 && mine.severity === target.severity)) return done("correct", q.points, correct, yours);
  if (mine.severity === target.severity) return done("partial", Math.round(q.points / 2), correct, yours);
  return done("wrong", 0, correct, yours);
}

export function gradeAttempt(ex: Exercise, answers: Record<string, Answer>, userId: string) {
  const results = ex.questions.map((q) => scoreQuestion(q, answers[q.id]));
  const score = results.reduce((s, r) => s + r.earned, 0);
  const maxScore = ex.questions.reduce((s, q) => s + q.points, 0);
  const info = db.prepare("INSERT INTO exercise_attempts (user_id, exercise_id, answers, score, max_score, submitted_at) VALUES (?,?,?,?,?,?)")
    .run(userId, ex.id, JSON.stringify(answers), score, maxScore, now());
  return { attemptId: Number(info.lastInsertRowid), exerciseId: ex.id, score, maxScore, percent: Math.round((score / maxScore) * 100), results };
}

export function leaderboard() {
  // Best attempt per user per exercise, summed across exercises.
  const rows = db.prepare(
    `SELECT u.id, u.name, u.role, a.exercise_id, MAX(a.score) AS best, a.max_score, COUNT(*) AS attempts, MAX(a.submitted_at) AS last
     FROM exercise_attempts a JOIN users u ON u.id = a.user_id
     GROUP BY u.id, a.exercise_id`,
  ).all() as { id: string; name: string; role: string; exercise_id: string; best: number; max_score: number; attempts: number; last: string }[];
  const byUser = new Map<string, { userId: string; name: string; role: string; total: number; possible: number; attempts: number; completed: number; last: string; exercises: Record<string, number> }>();
  for (const r of rows) {
    const u = byUser.get(r.id) ?? { userId: r.id, name: r.name, role: r.role, total: 0, possible: 0, attempts: 0, completed: 0, last: r.last, exercises: {} };
    u.total += r.best;
    u.possible += r.max_score;
    u.attempts += r.attempts;
    u.completed += 1;
    u.exercises[r.exercise_id] = Math.round((r.best / r.max_score) * 100);
    if (r.last > u.last) u.last = r.last;
    byUser.set(r.id, u);
  }
  const totalPossible = EXERCISES.reduce((s, e) => s + e.questions.reduce((t, q) => t + q.points, 0), 0);
  return [...byUser.values()]
    .map((u) => ({ ...u, percentOfAll: Math.round((u.total / totalPossible) * 100) }))
    .sort((a, b) => b.total - a.total || a.last.localeCompare(b.last));
}
