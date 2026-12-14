import { Router, type Request } from "express";
import { randomUUID } from "node:crypto";
import { z } from "zod";
import { db, now } from "./data/db.js";
import { demoAlerts, riskLevel, riskScore } from "./data/seed.js";
import { connectors } from "./mcp/connectorManager.js";
import { renderEngagementReport } from "./report.js";
import { scoreVector } from "./cvss.js";
import { training } from "./training/routes.js";
import { ai } from "./ai.js";
import { activeScenarioId } from "./training/service.js";
import { scenarioById } from "./training/content.js";
import {
  audit, clearLoginFailures, createSession, destroySession, destroyUserSessions, dummyVerify, hashPassword, loginLocked,
  passwordProblem, readCookie, recordLoginFailure, requireAuth, requirePermission, ROLE_PERMISSIONS, ROLES, SESSION_COOKIE,
  setSessionCookie, toAuthUser, verifyPassword, type Role,
} from "./auth.js";
import type { Engagement, Finding, Risk, Severity, SocAlert } from "./types.js";

export const api = Router();

const SEV_ORDER: Severity[] = ["critical", "high", "medium", "low", "info"];
const countBy = <T,>(items: T[], key: (t: T) => string) =>
  items.reduce<Record<string, number>>((acc, t) => ((acc[key(t)] = (acc[key(t)] ?? 0) + 1), acc), {});
const param = (req: Request, k: string) => String(req.params[k]);

// ---------------- Row mappers (snake_case DB → camelCase API) ----------------
type Row = Record<string, unknown>;
const toRisk = (r: Row): Risk => ({
  id: r.id as string, title: r.title as string, asset: r.asset as string, category: r.category as string,
  likelihood: r.likelihood as Risk["likelihood"], impact: r.impact as Risk["impact"], owner: r.owner as string,
  status: r.status as Risk["status"], treatment: r.treatment as string, dueDate: (r.due_date as string) ?? undefined, createdAt: r.created_at as string,
});
const toEngagement = (r: Row): Engagement => ({
  id: r.id as string, name: r.name as string, client: r.client as string, type: r.type as Engagement["type"],
  scope: JSON.parse(r.scope as string), status: r.status as Engagement["status"], startDate: r.start_date as string,
  endDate: (r.end_date as string) ?? undefined, lead: r.lead as string, summary: (r.summary as string) ?? "",
});
const toFinding = (r: Row): Finding => ({
  id: r.id as string, engagementId: r.engagement_id as string, title: r.title as string, severity: r.severity as Severity,
  cvss: r.cvss as number, cvssVector: (r.cvss_vector as string) ?? undefined, cwe: (r.cwe as string) ?? undefined, affected: r.affected as string, status: r.status as Finding["status"],
  recommendation: r.recommendation as string, description: (r.description as string) ?? "", evidence: (r.evidence as string) ?? "",
  discoveredAt: r.discovered_at as string,
});
const allRisks = () => (db.prepare("SELECT * FROM risks").all() as Row[]).map(toRisk);
const allFindings = () => (db.prepare("SELECT * FROM findings").all() as Row[]).map(toFinding);

/** Builds an UPDATE from a partial camelCase object, mapping keys to columns. */
function updateRow(table: string, id: string, patch: Record<string, unknown>, columns: Record<string, string>) {
  const entries = Object.entries(patch).filter(([k, v]) => v !== undefined && columns[k]);
  if (entries.length === 0) return 0;
  const sets = entries.map(([k]) => `${columns[k]} = @${k}`).join(", ");
  return db.prepare(`UPDATE ${table} SET ${sets} WHERE id = @__id`).run({ ...Object.fromEntries(entries), __id: id }).changes;
}

// =====================================================================
// Auth (public)
// =====================================================================
const LoginInput = z.object({ email: z.string().email().max(254), password: z.string().min(1).max(256) });

api.post("/auth/login", async (req, res) => {
  const { email, password } = LoginInput.parse(req.body);
  const key = `${email.toLowerCase()}|${req.ip}`;
  if (loginLocked(key)) {
    audit(req, "login_locked", "user", undefined, { email }, { email });
    return void res.status(429).json({ error: "Too many failed attempts. Try again in 15 minutes." });
  }
  const user = db.prepare("SELECT * FROM users WHERE email = ?").get(email) as (Row & { password_hash: string; active: number; id: string }) | undefined;
  const ok = user ? await verifyPassword(password, user.password_hash) : (await dummyVerify(password), false);
  if (!user || !ok || !user.active) {
    recordLoginFailure(key);
    audit(req, "login_failed", "user", user?.id, { email }, { id: user?.id, email });
    return void res.status(401).json({ error: "Invalid email or password" });
  }
  clearLoginFailures(key);
  const { token, expires } = createSession(user.id, req);
  setSessionCookie(res, token, expires);
  db.prepare("UPDATE users SET last_login_at = ? WHERE id = ?").run(now(), user.id);
  const authUser = toAuthUser(user as never);
  audit(req, "login", "user", user.id, undefined, authUser);
  res.json(authUser);
});

// Everything below requires a valid session.
api.use(requireAuth);

api.get("/auth/me", (req, res) => res.json(req.user));
api.use("/training", training);
api.use("/ai", ai);

api.post("/auth/logout", (req, res) => {
  destroySession(readCookie(req, SESSION_COOKIE));
  audit(req, "logout", "user", req.user!.id);
  res.clearCookie(SESSION_COOKIE, { path: "/" });
  res.status(204).end();
});

api.post("/auth/password", async (req, res) => {
  const { currentPassword, newPassword } = z.object({ currentPassword: z.string(), newPassword: z.string().max(256) }).parse(req.body);
  const row = db.prepare("SELECT password_hash FROM users WHERE id = ?").get(req.user!.id) as { password_hash: string };
  if (!(await verifyPassword(currentPassword, row.password_hash))) return void res.status(400).json({ error: "Current password is incorrect" });
  const problem = passwordProblem(newPassword) ?? (newPassword === currentPassword ? "New password must differ from the current one" : undefined);
  if (problem) return void res.status(400).json({ error: problem });
  db.prepare("UPDATE users SET password_hash = ?, must_change_password = 0 WHERE id = ?").run(await hashPassword(newPassword), req.user!.id);
  destroyUserSessions(req.user!.id, readCookie(req, SESSION_COOKIE)); // sign out other devices
  audit(req, "password_changed", "user", req.user!.id);
  res.json({ ...req.user, mustChangePassword: false });
});

// =====================================================================
// User management (admin)
// =====================================================================
const publicUser = (u: Row) => ({
  id: u.id, email: u.email, name: u.name, role: u.role, active: !!u.active, mustChangePassword: !!u.must_change_password,
  createdAt: u.created_at, lastLoginAt: u.last_login_at ?? null,
});
const RoleSchema = z.enum(ROLES);

api.get("/roles", (_req, res) => res.json(ROLES.map((r) => ({ role: r, permissions: ROLE_PERMISSIONS[r] }))));

api.get("/users", requirePermission("users:manage"), (_req, res) => {
  res.json((db.prepare("SELECT * FROM users ORDER BY created_at").all() as Row[]).map(publicUser));
});

api.post("/users", requirePermission("users:manage"), async (req, res) => {
  const input = z.object({ email: z.string().email().max(254), name: z.string().min(1).max(120), role: RoleSchema, password: z.string().max(256) }).parse(req.body);
  const problem = passwordProblem(input.password);
  if (problem) return void res.status(400).json({ error: problem });
  if (db.prepare("SELECT 1 FROM users WHERE email = ?").get(input.email)) return void res.status(409).json({ error: "A user with that email already exists" });
  const id = randomUUID();
  db.prepare("INSERT INTO users (id, email, name, password_hash, role, must_change_password, created_at) VALUES (?,?,?,?,?,1,?)").run(
    id, input.email, input.name, await hashPassword(input.password), input.role, now(),
  );
  audit(req, "user_created", "user", id, { email: input.email, role: input.role });
  res.status(201).json(publicUser(db.prepare("SELECT * FROM users WHERE id = ?").get(id) as Row));
});

const activeAdmins = () => (db.prepare("SELECT COUNT(*) AS n FROM users WHERE role = 'admin' AND active = 1").get() as { n: number }).n;

api.patch("/users/:id", requirePermission("users:manage"), async (req, res) => {
  const id = param(req, "id");
  const input = z.object({ name: z.string().min(1).max(120).optional(), role: RoleSchema.optional(), active: z.boolean().optional(), password: z.string().max(256).optional() }).parse(req.body);
  const target = db.prepare("SELECT * FROM users WHERE id = ?").get(id) as Row | undefined;
  if (!target) return void res.status(404).json({ error: "Not found" });
  const losingAdmin = target.role === "admin" && target.active && ((input.role && input.role !== "admin") || input.active === false);
  if (losingAdmin && activeAdmins() <= 1) return void res.status(400).json({ error: "At least one active administrator is required" });

  if (input.password !== undefined) {
    const problem = passwordProblem(input.password);
    if (problem) return void res.status(400).json({ error: problem });
    db.prepare("UPDATE users SET password_hash = ?, must_change_password = 1 WHERE id = ?").run(await hashPassword(input.password), id);
  }
  if (input.name !== undefined) db.prepare("UPDATE users SET name = ? WHERE id = ?").run(input.name, id);
  if (input.role !== undefined) db.prepare("UPDATE users SET role = ? WHERE id = ?").run(input.role, id);
  if (input.active !== undefined) db.prepare("UPDATE users SET active = ? WHERE id = ?").run(input.active ? 1 : 0, id);
  // Role change, deactivation or password reset revokes existing sessions.
  if (input.role !== undefined || input.active === false || input.password !== undefined) destroyUserSessions(id);

  audit(req, "user_updated", "user", id, { ...input, password: input.password ? "(reset)" : undefined });
  res.json(publicUser(db.prepare("SELECT * FROM users WHERE id = ?").get(id) as Row));
});

// =====================================================================
// Audit log (admin)
// =====================================================================
api.get("/audit", requirePermission("audit:read"), (req, res) => {
  const limit = Math.min(Number(req.query.limit ?? 200), 1000);
  res.json(db.prepare("SELECT * FROM audit_log ORDER BY id DESC LIMIT ?").all(limit));
});

// =====================================================================
// Overview
// =====================================================================
type AlertMode = "demo" | "live" | "training";
const toTrainingAlert = (r: Row): SocAlert => ({
  id: r.id as string, source: "training", sourceName: r.source_name as string, category: r.category as SocAlert["category"], title: r.title as string,
  severity: r.severity as Severity, host: (r.host as string) ?? undefined, user: (r.user as string) ?? undefined,
  mitreTactic: (r.mitre_tactic as string) ?? undefined, status: r.status as SocAlert["status"], timestamp: r.timestamp as string,
});

/** Training scenario alerts take the place of demo data; live connector alerts are always included when connected. */
async function getAlerts(): Promise<{ mode: AlertMode; scenario: string | null; alerts: SocAlert[] }> {
  const scenarioId = activeScenarioId();
  const live = connectors.hasLiveConnectors ? await connectors.fetchAlerts() : [];
  const scenarioAlerts = scenarioId ? (db.prepare("SELECT * FROM training_alerts").all() as Row[]).map(toTrainingAlert) : [];
  const mode: AlertMode = scenarioId ? "training" : connectors.hasLiveConnectors ? "live" : "demo";
  const alerts = [...scenarioAlerts, ...live, ...(mode === "demo" ? demoAlerts() : [])];
  // Overlay triage status stored locally (alerts themselves live in the SIEM/EDR).
  const triage = new Map((db.prepare("SELECT alert_id, status FROM alert_triage").all() as { alert_id: string; status: SocAlert["status"] }[]).map((t) => [t.alert_id, t.status]));
  for (const a of alerts) a.status = triage.get(a.id) ?? a.status;
  return { mode, scenario: scenarioId ? (scenarioById(scenarioId)?.title ?? scenarioId) : null, alerts };
}

api.get("/overview", async (_req, res) => {
  const { mode, scenario, alerts } = await getAlerts();
  const openRisks = allRisks().filter((r) => r.status !== "closed");
  const openFindings = allFindings().filter((f) => f.status !== "remediated");
  const { n: activeEngagements } = db.prepare("SELECT COUNT(*) AS n FROM engagements WHERE status != 'completed'").get() as { n: number };
  res.json({
    risk: { open: openRisks.length, byLevel: countBy(openRisks, (r) => riskLevel(riskScore(r))) },
    soc: {
      mode,
      scenario,
      activeAlerts: alerts.filter((a) => !["resolved", "false_positive"].includes(a.status)).length,
      bySeverity: countBy(alerts, (a) => a.severity),
      connectors: connectors.list().map(({ id, name, category, state }) => ({ id, name, category, state })),
    },
    vapt: { activeEngagements, openFindings: openFindings.length, bySeverity: countBy(openFindings, (f) => f.severity) },
  });
});

// =====================================================================
// Risk Assessment
// =====================================================================
const RiskInput = z.object({
  title: z.string().min(3).max(300),
  asset: z.string().min(1).max(200),
  category: z.string().min(1).max(100),
  likelihood: z.coerce.number().int().min(1).max(5),
  impact: z.coerce.number().int().min(1).max(5),
  owner: z.string().min(1).max(200),
  status: z.enum(["open", "mitigating", "accepted", "closed"]).default("open"),
  treatment: z.string().max(2000).default(""),
  dueDate: z.string().max(40).optional().transform((v) => v || undefined),
});
const RISK_COLS = { title: "title", asset: "asset", category: "category", likelihood: "likelihood", impact: "impact", owner: "owner", status: "status", treatment: "treatment", dueDate: "due_date" };

api.get("/risks", (_req, res) => {
  res.json(allRisks().map((r) => ({ ...r, score: riskScore(r), level: riskLevel(riskScore(r)) })).sort((a, b) => b.score - a.score));
});
api.post("/risks", requirePermission("risk:write"), (req, res) => {
  const i = RiskInput.parse(req.body);
  const id = randomUUID();
  db.prepare(`INSERT INTO risks (id, title, asset, category, likelihood, impact, owner, status, treatment, due_date, created_at, created_by)
    VALUES (?,?,?,?,?,?,?,?,?,?,?,?)`).run(id, i.title, i.asset, i.category, i.likelihood, i.impact, i.owner, i.status, i.treatment, i.dueDate ?? null, now(), req.user!.id);
  audit(req, "risk_created", "risk", id, { title: i.title });
  res.status(201).json(toRisk(db.prepare("SELECT * FROM risks WHERE id = ?").get(id) as Row));
});
api.patch("/risks/:id", requirePermission("risk:write"), (req, res) => {
  const id = param(req, "id");
  const patch = RiskInput.partial().parse(req.body);
  if (!updateRow("risks", id, patch, RISK_COLS) && !db.prepare("SELECT 1 FROM risks WHERE id = ?").get(id)) return void res.status(404).json({ error: "Not found" });
  db.prepare("UPDATE risks SET updated_at = ? WHERE id = ?").run(now(), id);
  audit(req, "risk_updated", "risk", id, patch);
  res.json(toRisk(db.prepare("SELECT * FROM risks WHERE id = ?").get(id) as Row));
});
api.delete("/risks/:id", requirePermission("risk:write"), (req, res) => {
  const id = param(req, "id");
  if (!db.prepare("DELETE FROM risks WHERE id = ?").run(id).changes) return void res.status(404).json({ error: "Not found" });
  audit(req, "risk_deleted", "risk", id);
  res.status(204).end();
});

// =====================================================================
// SOC
// =====================================================================
api.get("/soc/alerts", async (_req, res) => {
  const { mode, scenario, alerts } = await getAlerts();
  alerts.sort((a, b) => SEV_ORDER.indexOf(a.severity) - SEV_ORDER.indexOf(b.severity) || b.timestamp.localeCompare(a.timestamp));
  res.json({ mode, scenario, alerts });
});
api.patch("/soc/alerts/:id", requirePermission("soc:write"), (req, res) => {
  const id = param(req, "id");
  const { status, note } = z.object({ status: z.enum(["new", "triaging", "escalated", "resolved", "false_positive"]), note: z.string().max(2000).optional() }).parse(req.body);
  db.prepare(`INSERT INTO alert_triage (alert_id, status, note, updated_by, updated_at) VALUES (?,?,?,?,?)
    ON CONFLICT(alert_id) DO UPDATE SET status = excluded.status, note = COALESCE(excluded.note, note), updated_by = excluded.updated_by, updated_at = excluded.updated_at`)
    .run(id, status, note ?? null, req.user!.id, now());
  audit(req, "alert_triaged", "alert", id, { status });
  res.json({ id, status });
});

api.get("/connectors", (_req, res) => res.json(connectors.list()));
api.post("/connectors/:id/reconnect", requirePermission("connectors:manage"), async (req, res) => {
  audit(req, "connector_reconnect", "connector", param(req, "id"));
  res.json(await connectors.reconnect(param(req, "id")));
});
api.post("/connectors/:id/tools/:tool", requirePermission("connectors:manage"), async (req, res) => {
  const args = z.record(z.unknown()).default({}).parse(req.body ?? {});
  audit(req, "connector_tool_call", "connector", param(req, "id"), { tool: param(req, "tool"), args });
  res.json(await connectors.callTool(param(req, "id"), param(req, "tool"), args));
});

// =====================================================================
// VAPT / Pen Testing
// =====================================================================
const EngagementInput = z.object({
  name: z.string().min(3).max(200),
  client: z.string().min(1).max(200),
  type: z.enum(["vulnerability_assessment", "penetration_test", "web_app", "network", "cloud", "red_team"]),
  scope: z.array(z.string().max(500)).max(500).default([]),
  status: z.enum(["planning", "in_progress", "reporting", "completed"]).default("planning"),
  startDate: z.string().min(1).max(40),
  endDate: z.string().max(40).optional().transform((v) => v || undefined),
  lead: z.string().min(1).max(200),
  summary: z.string().max(10000).default(""),
});
const ENGAGEMENT_COLS = { name: "name", client: "client", type: "type", status: "status", startDate: "start_date", endDate: "end_date", lead: "lead", summary: "summary" };
const FindingInput = z.object({
  title: z.string().min(3).max(300),
  severity: z.enum(["critical", "high", "medium", "low", "info"]),
  cvss: z.coerce.number().min(0).max(10),
  cvssVector: z.string().max(120).optional().transform((v) => v || undefined),
  cwe: z.string().max(40).optional().transform((v) => v || undefined),
  affected: z.string().min(1).max(500),
  status: z.enum(["open", "remediated", "retest", "risk_accepted"]).default("open"),
  recommendation: z.string().max(4000).default(""),
  description: z.string().max(10000).default(""),
  evidence: z.string().max(20000).default(""),
});
/** A CVSS vector, when given, is authoritative: score and severity are recomputed from it. */
function applyVector<T extends { cvssVector?: string; cvss?: number; severity?: string }>(f: T): T {
  if (!f.cvssVector) return f;
  const scored = scoreVector(f.cvssVector);
  if (!scored) throw new z.ZodError([{ code: "custom", path: ["cvssVector"], message: "Not a valid CVSS v3.1 base vector" }]);
  return { ...f, cvssVector: scored.vector, cvss: scored.score, severity: scored.severity };
}
const FINDING_COLS = { cvssVector: "cvss_vector", title: "title", severity: "severity", cvss: "cvss", cwe: "cwe", affected: "affected", status: "status", recommendation: "recommendation", description: "description", evidence: "evidence" };

api.get("/engagements", (_req, res) => {
  const findings = allFindings();
  res.json(
    (db.prepare("SELECT * FROM engagements ORDER BY start_date DESC").all() as Row[]).map(toEngagement).map((e) => {
      const fs = findings.filter((f) => f.engagementId === e.id);
      return { ...e, findingCount: fs.length, bySeverity: countBy(fs, (f) => f.severity) };
    }),
  );
});
api.post("/engagements", requirePermission("vapt:write"), (req, res) => {
  const e = EngagementInput.parse(req.body);
  const id = randomUUID();
  db.prepare(`INSERT INTO engagements (id, name, client, type, scope, status, start_date, end_date, lead, summary, created_by) VALUES (?,?,?,?,?,?,?,?,?,?,?)`)
    .run(id, e.name, e.client, e.type, JSON.stringify(e.scope), e.status, e.startDate, e.endDate ?? null, e.lead, e.summary, req.user!.id);
  audit(req, "engagement_created", "engagement", id, { name: e.name });
  res.status(201).json(toEngagement(db.prepare("SELECT * FROM engagements WHERE id = ?").get(id) as Row));
});
api.patch("/engagements/:id", requirePermission("vapt:write"), (req, res) => {
  const id = param(req, "id");
  const { scope, ...patch } = EngagementInput.partial().parse(req.body);
  const changed = updateRow("engagements", id, patch, ENGAGEMENT_COLS) + (scope ? db.prepare("UPDATE engagements SET scope = ? WHERE id = ?").run(JSON.stringify(scope), id).changes : 0);
  if (!changed && !db.prepare("SELECT 1 FROM engagements WHERE id = ?").get(id)) return void res.status(404).json({ error: "Not found" });
  audit(req, "engagement_updated", "engagement", id, { ...patch, summary: patch.summary !== undefined ? "(edited)" : undefined, scope });
  res.json(toEngagement(db.prepare("SELECT * FROM engagements WHERE id = ?").get(id) as Row));
});

/** PDF report. Readable by any signed-in user (same as the findings view); every download is audited. */
api.get("/engagements/:id/report.pdf", (req, res) => {
  const id = param(req, "id");
  const row = db.prepare("SELECT * FROM engagements WHERE id = ?").get(id) as Row | undefined;
  if (!row) return void res.status(404).json({ error: "Engagement not found" });
  const engagement = toEngagement(row);
  const findings = (db.prepare("SELECT * FROM findings WHERE engagement_id = ?").all(id) as Row[]).map(toFinding);
  const safeName = engagement.name.replace(/[^A-Za-z0-9-]+/g, "_").slice(0, 80);
  res.setHeader("Content-Type", "application/pdf");
  res.setHeader("Content-Disposition", `attachment; filename="RHR-VAPT-Report-${safeName}-${new Date().toISOString().slice(0, 10)}.pdf"`);
  res.setHeader("Cache-Control", "no-store");
  audit(req, "report_downloaded", "engagement", id, { findings: findings.length });
  renderEngagementReport(engagement, findings, req.user!).pipe(res);
});

api.get("/findings", (req, res) => {
  const { engagementId } = req.query;
  const rows = engagementId
    ? db.prepare("SELECT * FROM findings WHERE engagement_id = ? ORDER BY cvss DESC").all(String(engagementId))
    : db.prepare("SELECT * FROM findings ORDER BY cvss DESC").all();
  res.json((rows as Row[]).map(toFinding));
});
api.post("/engagements/:id/findings", requirePermission("vapt:write"), (req, res) => {
  const engagementId = param(req, "id");
  if (!db.prepare("SELECT 1 FROM engagements WHERE id = ?").get(engagementId)) return void res.status(404).json({ error: "Engagement not found" });
  const f = applyVector(FindingInput.parse(req.body));
  const id = randomUUID();
  db.prepare(`INSERT INTO findings (id, engagement_id, title, severity, cvss, cvss_vector, cwe, affected, status, recommendation, description, evidence, discovered_at, created_by) VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?)`)
    .run(id, engagementId, f.title, f.severity, f.cvss, f.cvssVector ?? null, f.cwe ?? null, f.affected, f.status, f.recommendation, f.description, f.evidence, now(), req.user!.id);
  audit(req, "finding_created", "finding", id, { title: f.title, severity: f.severity });
  res.status(201).json(toFinding(db.prepare("SELECT * FROM findings WHERE id = ?").get(id) as Row));
});
api.patch("/findings/:id", requirePermission("vapt:write"), (req, res) => {
  const id = param(req, "id");
  const patch = applyVector(FindingInput.partial().parse(req.body));
  if (!updateRow("findings", id, patch, FINDING_COLS) && !db.prepare("SELECT 1 FROM findings WHERE id = ?").get(id)) return void res.status(404).json({ error: "Not found" });
  audit(req, "finding_updated", "finding", id, patch);
  res.json(toFinding(db.prepare("SELECT * FROM findings WHERE id = ?").get(id) as Row));
});

export type { Role };
