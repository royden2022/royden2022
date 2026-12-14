import { Router } from "express";
import { randomUUID } from "node:crypto";
import { z } from "zod";
import { demoAlerts, riskLevel, riskScore, store } from "./data/store.js";
import { connectors } from "./mcp/connectorManager.js";
import type { Severity } from "./types.js";

export const api = Router();

const SEV_ORDER: Severity[] = ["critical", "high", "medium", "low", "info"];
const countBy = <T,>(items: T[], key: (t: T) => string) =>
  items.reduce<Record<string, number>>((acc, t) => ((acc[key(t)] = (acc[key(t)] ?? 0) + 1), acc), {});

async function getAlerts() {
  if (!connectors.hasLiveConnectors) return { mode: "demo" as const, alerts: demoAlerts() };
  return { mode: "live" as const, alerts: await connectors.fetchAlerts() };
}

// ---------------- Overview ----------------
api.get("/overview", async (_req, res) => {
  const { mode, alerts } = await getAlerts();
  const openRisks = store.risks.filter((r) => r.status !== "closed");
  const openFindings = store.findings.filter((f) => f.status !== "remediated");
  res.json({
    risk: {
      open: openRisks.length,
      byLevel: countBy(openRisks, (r) => riskLevel(riskScore(r))),
    },
    soc: {
      mode,
      activeAlerts: alerts.filter((a) => !["resolved", "false_positive"].includes(a.status)).length,
      bySeverity: countBy(alerts, (a) => a.severity),
      connectors: connectors.list().map(({ id, name, category, state }) => ({ id, name, category, state })),
    },
    vapt: {
      activeEngagements: store.engagements.filter((e) => e.status !== "completed").length,
      openFindings: openFindings.length,
      bySeverity: countBy(openFindings, (f) => f.severity),
    },
  });
});

// ---------------- Risk Assessment ----------------
const RiskInput = z.object({
  title: z.string().min(3),
  asset: z.string().min(1),
  category: z.string().min(1),
  likelihood: z.coerce.number().int().min(1).max(5),
  impact: z.coerce.number().int().min(1).max(5),
  owner: z.string().min(1),
  status: z.enum(["open", "mitigating", "accepted", "closed"]).default("open"),
  treatment: z.string().default(""),
  dueDate: z.string().optional(),
});

api.get("/risks", (_req, res) => {
  res.json(store.risks.map((r) => ({ ...r, score: riskScore(r), level: riskLevel(riskScore(r)) })).sort((a, b) => b.score - a.score));
});
api.post("/risks", (req, res) => {
  const input = RiskInput.parse(req.body);
  const risk = { ...input, id: randomUUID(), createdAt: new Date().toISOString() } as (typeof store.risks)[number];
  store.risks.push(risk);
  res.status(201).json(risk);
});
api.patch("/risks/:id", (req, res) => {
  const risk = store.risks.find((r) => r.id === req.params.id);
  if (!risk) return void res.status(404).json({ error: "Not found" });
  Object.assign(risk, RiskInput.partial().parse(req.body));
  res.json(risk);
});
api.delete("/risks/:id", (req, res) => {
  store.risks = store.risks.filter((r) => r.id !== req.params.id);
  res.status(204).end();
});

// ---------------- SOC ----------------
api.get("/soc/alerts", async (_req, res) => {
  const { mode, alerts } = await getAlerts();
  alerts.sort((a, b) => SEV_ORDER.indexOf(a.severity) - SEV_ORDER.indexOf(b.severity) || b.timestamp.localeCompare(a.timestamp));
  res.json({ mode, alerts });
});
api.get("/connectors", (_req, res) => res.json(connectors.list()));
api.post("/connectors/:id/reconnect", async (req, res) => res.json(await connectors.reconnect(req.params.id)));
api.post("/connectors/:id/tools/:tool", async (req, res) => {
  const args = z.record(z.unknown()).default({}).parse(req.body ?? {});
  res.json(await connectors.callTool(req.params.id, req.params.tool, args));
});

// ---------------- VAPT / Pen Testing ----------------
const EngagementInput = z.object({
  name: z.string().min(3),
  client: z.string().min(1),
  type: z.enum(["vulnerability_assessment", "penetration_test", "web_app", "network", "cloud", "red_team"]),
  scope: z.array(z.string()).default([]),
  status: z.enum(["planning", "in_progress", "reporting", "completed"]).default("planning"),
  startDate: z.string(),
  endDate: z.string().optional(),
  lead: z.string().min(1),
});
const FindingInput = z.object({
  title: z.string().min(3),
  severity: z.enum(["critical", "high", "medium", "low", "info"]),
  cvss: z.coerce.number().min(0).max(10),
  cwe: z.string().optional(),
  affected: z.string().min(1),
  status: z.enum(["open", "remediated", "retest", "risk_accepted"]).default("open"),
  recommendation: z.string().default(""),
});

api.get("/engagements", (_req, res) => {
  res.json(
    store.engagements.map((e) => {
      const fs = store.findings.filter((f) => f.engagementId === e.id);
      return { ...e, findingCount: fs.length, bySeverity: countBy(fs, (f) => f.severity) };
    }),
  );
});
api.post("/engagements", (req, res) => {
  const e = { ...EngagementInput.parse(req.body), id: randomUUID() };
  store.engagements.push(e);
  res.status(201).json(e);
});
api.get("/findings", (req, res) => {
  const { engagementId } = req.query;
  const list = engagementId ? store.findings.filter((f) => f.engagementId === engagementId) : store.findings;
  res.json([...list].sort((a, b) => b.cvss - a.cvss));
});
api.post("/engagements/:id/findings", (req, res) => {
  if (!store.engagements.some((e) => e.id === req.params.id)) return void res.status(404).json({ error: "Engagement not found" });
  const f = { ...FindingInput.parse(req.body), id: randomUUID(), engagementId: req.params.id, discoveredAt: new Date().toISOString() };
  store.findings.push(f);
  res.status(201).json(f);
});
api.patch("/findings/:id", (req, res) => {
  const f = store.findings.find((x) => x.id === req.params.id);
  if (!f) return void res.status(404).json({ error: "Not found" });
  Object.assign(f, FindingInput.partial().parse(req.body));
  res.json(f);
});
