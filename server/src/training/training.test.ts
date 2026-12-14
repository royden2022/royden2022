process.env.RHR_DB_FILE = ":memory:";
import { test } from "node:test";
import assert from "node:assert/strict";
import { randomUUID } from "node:crypto";

const { db, now } = await import("../data/db.js");
const { EXERCISES, SCENARIOS, exerciseById } = await import("./content.js");
const { gradeAttempt, leaderboard, loadScenario, publicExercise, resetDemoData, activeScenarioId } = await import("./service.js");
const { scoreVector } = await import("../cvss.js");

const userId = randomUUID();
db.prepare("INSERT INTO users (id, email, name, password_hash, role, created_at) VALUES (?,?,?,?,?,?)").run(userId, "t@x.local", "Trainee", "x", "trainee", now());

test("content is internally consistent", () => {
  for (const s of SCENARIOS) {
    assert.ok(exerciseById(s.exerciseId), `exercise for ${s.id}`);
    for (const f of s.engagement?.findings ?? []) assert.ok(scoreVector(f.cvssVector), f.cvssVector);
  }
  for (const e of EXERCISES) {
    for (const q of e.questions) {
      if (q.type === "choice") assert.ok(q.answer >= 0 && q.answer < q.options.length, `${e.id}/${q.id}`);
      if (q.type === "cvss") assert.ok(scoreVector(q.answer), `${e.id}/${q.id}`);
    }
  }
});

test("public exercise hides answers and explanations", () => {
  const json = JSON.stringify(publicExercise(EXERCISES[0]));
  assert.ok(!json.includes('"answer"') && !json.includes('"explanation"'));
});

test("perfect answers score 100%", () => {
  for (const e of EXERCISES) {
    const answers = Object.fromEntries(e.questions.map((q) => [q.id, q.answer]));
    assert.equal(gradeAttempt(e, answers, userId).percent, 100, e.id);
  }
});

test("partial credit and wrong answers", () => {
  const e = exerciseById("ex-ransomware")!;
  const r = gradeAttempt(e, { q1: 0, q6: { likelihood: 3, impact: 5 } }, userId);
  assert.equal(r.results.find((x) => x.id === "q1")!.result, "wrong");
  assert.equal(r.results.find((x) => x.id === "q6")!.result, "partial");
  assert.equal(r.results.find((x) => x.id === "q2")!.result, "unanswered");

  const web = exerciseById("ex-web")!;
  const sameBand = gradeAttempt(web, { q1: "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:L" }, userId); // 9.4, critical
  assert.equal(sameBand.results[0].result, "correct");
  const wrongBand = gradeAttempt(web, { q1: "CVSS:3.1/AV:L/AC:H/PR:H/UI:R/S:U/C:L/I:N/A:N" }, userId);
  assert.equal(wrongBand.results[0].result, "wrong");
});

test("leaderboard keeps each user's best attempt per exercise", () => {
  const rows = leaderboard();
  const me = rows.find((r) => r.userId === userId)!;
  assert.equal(me.completed, EXERCISES.length);
  assert.equal(me.percentOfAll, 100);
});

test("loading a scenario replaces working data; reset restores the sample", () => {
  loadScenario("ransomware-nightlock", userId);
  assert.equal(activeScenarioId(), "ransomware-nightlock");
  const n = (t: string) => (db.prepare(`SELECT COUNT(*) AS n FROM ${t}`).get() as { n: number }).n;
  assert.equal(n("training_alerts"), SCENARIOS[1].alerts.length);
  assert.equal(n("risks"), SCENARIOS[1].risks.length);
  assert.equal(n("findings"), SCENARIOS[1].engagement!.findings.length);
  resetDemoData();
  assert.equal(activeScenarioId(), null);
  assert.equal(n("training_alerts"), 0);
  assert.ok(n("risks") > 0 && n("engagements") === 3);
  assert.equal(n("exercise_attempts") > 0, true, "results survive a reset");
});
