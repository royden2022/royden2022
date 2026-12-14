import { Router } from "express";
import { z } from "zod";
import { db } from "../data/db.js";
import { audit, can, requirePermission } from "../auth.js";
import { EXERCISES, exerciseById, SCENARIOS, scenarioById } from "./content.js";
import { activeScenarioId, gradeAttempt, leaderboard, loadScenario, publicExercise, resetDemoData, type Answer } from "./service.js";

export const training = Router();

training.get("/scenarios", (_req, res) => {
  res.json({
    active: activeScenarioId(),
    scenarios: SCENARIOS.map((s) => ({
      id: s.id, title: s.title, difficulty: s.difficulty, summary: s.summary, briefing: s.briefing, objectives: s.objectives,
      exerciseId: s.exerciseId, alerts: s.alerts.length, risks: s.risks.length, findings: s.engagement?.findings.length ?? 0,
    })),
  });
});

training.post("/scenarios/:id/load", requirePermission("training:manage"), (req, res) => {
  const id = String(req.params.id);
  if (!scenarioById(id)) return void res.status(404).json({ error: "Scenario not found" });
  const sc = loadScenario(id, req.user!.id);
  audit(req, "scenario_loaded", "scenario", id, { title: sc.title });
  res.json({ active: sc.id });
});

training.post("/reset", requirePermission("training:manage"), (req, res) => {
  resetDemoData();
  audit(req, "demo_data_reset", "training");
  res.json({ active: null });
});

training.get("/exercises", requirePermission("training:take"), (req, res) => {
  const mine = db.prepare("SELECT exercise_id, MAX(score) AS best, max_score, COUNT(*) AS attempts FROM exercise_attempts WHERE user_id = ? GROUP BY exercise_id").all(req.user!.id) as
    { exercise_id: string; best: number; max_score: number; attempts: number }[];
  res.json(
    EXERCISES.map((e) => {
      const m = mine.find((x) => x.exercise_id === e.id);
      return {
        id: e.id, scenarioId: e.scenarioId, title: e.title, description: e.description, minutes: e.minutes, questions: e.questions.length,
        maxScore: e.questions.reduce((s, q) => s + q.points, 0), myBest: m ? Math.round((m.best / m.max_score) * 100) : null, myAttempts: m?.attempts ?? 0,
      };
    }),
  );
});

training.get("/exercises/:id", requirePermission("training:take"), (req, res) => {
  const ex = exerciseById(String(req.params.id));
  if (!ex) return void res.status(404).json({ error: "Exercise not found" });
  res.json(publicExercise(ex));
});

const AnswerSchema = z.union([z.number().int(), z.string().max(120), z.object({ likelihood: z.number().int(), impact: z.number().int() }), z.null()]);

training.post("/exercises/:id/attempts", requirePermission("training:take"), (req, res) => {
  const ex = exerciseById(String(req.params.id));
  if (!ex) return void res.status(404).json({ error: "Exercise not found" });
  const { answers } = z.object({ answers: z.record(AnswerSchema) }).parse(req.body);
  const result = gradeAttempt(ex, answers as Record<string, Answer>, req.user!.id);
  audit(req, "exercise_submitted", "exercise", ex.id, { score: result.score, maxScore: result.maxScore });
  res.status(201).json(result);
});

/** Everyone sees the leaderboard; instructors and admins also get each person's per-exercise breakdown. */
training.get("/leaderboard", requirePermission("training:take"), (req, res) => {
  const full = can(req.user, "training:manage");
  res.json({
    exercises: EXERCISES.map((e) => ({ id: e.id, title: e.title })),
    detailed: full,
    rows: leaderboard().map((r) => (full ? r : { ...r, exercises: {} })),
  });
});
