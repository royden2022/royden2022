import express, { type NextFunction, type Request, type Response } from "express";
import cors from "cors";
import path from "node:path";
import { existsSync } from "node:fs";
import { fileURLToPath } from "node:url";
import { ZodError } from "zod";
import { db } from "./data/db.js";
import { seedDemoData } from "./data/seed.js";
import { bootstrapAdmin } from "./auth.js";
import { api } from "./routes.js";
import { connectors } from "./mcp/connectorManager.js";
import { GCS_BUCKET, uploadSnapshot } from "./gcs.js";
import { tmpdir } from "node:os";

const PORT = Number(process.env.PORT ?? 4000);
const CONNECTORS_FILE = process.env.RHR_CONNECTORS_FILE ?? "./connectors.json";

const app = express();
app.disable("x-powered-by");
// Behind a reverse proxy (nginx, load balancer) set RHR_TRUST_PROXY=1 so req.ip is the client's address.
if (process.env.RHR_TRUST_PROXY) app.set("trust proxy", Number(process.env.RHR_TRUST_PROXY) || process.env.RHR_TRUST_PROXY);

app.use((_req, res, next) => {
  res.setHeader("X-Content-Type-Options", "nosniff");
  res.setHeader("X-Frame-Options", "DENY");
  res.setHeader("Referrer-Policy", "no-referrer");
  res.setHeader("Content-Security-Policy", "default-src 'self'; img-src 'self' data:; style-src 'self' 'unsafe-inline'; frame-ancestors 'none'");
  if (process.env.NODE_ENV === "production") res.setHeader("Strict-Transport-Security", "max-age=31536000; includeSubDomains");
  next();
});
// Only needed if the dashboard is served from a different origin than the API.
if (process.env.RHR_CORS_ORIGIN) app.use(cors({ origin: process.env.RHR_CORS_ORIGIN, credentials: true }));
app.use(express.json({ limit: "1mb" }));

// CSRF defence in depth (on top of SameSite=Strict cookies): state-changing requests must be JSON,
// which a cross-site HTML form cannot send without a CORS preflight.
app.use("/api", (req, res, next) => {
  if (["GET", "HEAD", "OPTIONS"].includes(req.method) || req.is("application/json") || req.headers["content-length"] === "0" || !req.headers["content-length"]) return next();
  res.status(415).json({ error: "Content-Type must be application/json" });
});

app.get("/api/health", (_req, res) => res.json({ ok: true, app: "RHR SECURITY PLUS" }));
app.use("/api", api);

// Serve the built dashboard in production.
const clientDist = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "../../client/dist");
if (existsSync(clientDist)) {
  app.use(express.static(clientDist));
  app.get(/^(?!\/api).*/, (_req, res) => res.sendFile(path.join(clientDist, "index.html")));
}

app.use((err: unknown, _req: Request, res: Response, _next: NextFunction) => {
  if (err instanceof ZodError) return void res.status(400).json({ error: err.issues.map((i) => `${i.path.join(".")}: ${i.message}`).join("; "), issues: err.issues });
  console.error(err);
  res.status(500).json({ error: "Internal error" });
});

seedDemoData();
await bootstrapAdmin();
// Drop expired sessions hourly.
setInterval(() => db.prepare("DELETE FROM sessions WHERE expires_at < ?").run(new Date().toISOString()), 3_600_000).unref();

// Cloud Storage backup (Cloud Run): snapshot every few minutes when something changed, and on shutdown.
let lastBackedUp = -1;
async function backupNow(reason: string) {
  if (!GCS_BUCKET) return;
  const { n } = db.prepare("SELECT total_changes() AS n").get() as { n: number };
  if (n === lastBackedUp) return;
  const snap = path.join(tmpdir(), `rhr-snapshot-${process.pid}.db`);
  try {
    await db.backup(snap);
    await uploadSnapshot(snap);
    lastBackedUp = n;
    console.log(`[gcs] Backup uploaded (${reason}).`);
  } catch (err) {
    console.error((err as Error).message);
  }
}
if (GCS_BUCKET) {
  const minutes = Number(process.env.RHR_GCS_BACKUP_MINUTES ?? 2);
  setInterval(() => void backupNow("scheduled"), minutes * 60_000).unref();
}

await connectors.load(CONNECTORS_FILE).catch((e) => console.error("[mcp] failed to load connectors:", e.message));
const server = app.listen(PORT, () => console.log(`RHR SECURITY PLUS API listening on http://localhost:${PORT}`));

for (const sig of ["SIGINT", "SIGTERM"] as const) {
  process.on(sig, async () => {
    await backupNow(sig); // Cloud Run allows ~10 s after SIGTERM
    await connectors.closeAll();
    server.close(() => {
      db.close();
      process.exit(0);
    });
  });
}
