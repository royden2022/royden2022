import express, { type NextFunction, type Request, type Response } from "express";
import cors from "cors";
import { timingSafeEqual } from "node:crypto";
import path from "node:path";
import { existsSync } from "node:fs";
import { fileURLToPath } from "node:url";
import { ZodError } from "zod";
import { api } from "./routes.js";
import { connectors } from "./mcp/connectorManager.js";

const PORT = Number(process.env.PORT ?? 4000);
const TOKEN = process.env.RHR_API_TOKEN ?? "";
const CONNECTORS_FILE = process.env.RHR_CONNECTORS_FILE ?? "./connectors.json";

const app = express();
app.disable("x-powered-by");
app.use(cors({ origin: process.env.RHR_CORS_ORIGIN ?? "http://localhost:5173" }));
app.use(express.json({ limit: "1mb" }));

app.get("/api/health", (_req, res) => res.json({ ok: true, app: "RHR SECURITY PLUS" }));

// Optional bearer-token auth. Set RHR_API_TOKEN in production (and put a proper IdP / SSO in front).
app.use("/api", (req, res, next) => {
  if (!TOKEN) return next();
  const got = Buffer.from((req.headers.authorization ?? "").replace(/^Bearer\s+/i, ""));
  const want = Buffer.from(TOKEN);
  if (got.length === want.length && timingSafeEqual(got, want)) return next();
  res.status(401).json({ error: "Unauthorized" });
});
app.use("/api", api);

// Serve the built dashboard in production.
const clientDist = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "../../client/dist");
if (existsSync(clientDist)) {
  app.use(express.static(clientDist));
  app.get(/^(?!\/api).*/, (_req, res) => res.sendFile(path.join(clientDist, "index.html")));
}

app.use((err: unknown, _req: Request, res: Response, _next: NextFunction) => {
  if (err instanceof ZodError) return void res.status(400).json({ error: "Validation failed", issues: err.issues });
  console.error(err);
  res.status(500).json({ error: err instanceof Error ? err.message : "Internal error" });
});

await connectors.load(CONNECTORS_FILE).catch((e) => console.error("[mcp] failed to load connectors:", e.message));
const server = app.listen(PORT, () => console.log(`RHR SECURITY PLUS API listening on http://localhost:${PORT}`));

for (const sig of ["SIGINT", "SIGTERM"] as const) {
  process.on(sig, async () => {
    await connectors.closeAll();
    server.close(() => process.exit(0));
  });
}
