import { readFile } from "node:fs/promises";
import { existsSync } from "node:fs";
import { Client } from "@modelcontextprotocol/sdk/client/index.js";
import { StdioClientTransport } from "@modelcontextprotocol/sdk/client/stdio.js";
import { StreamableHTTPClientTransport } from "@modelcontextprotocol/sdk/client/streamableHttp.js";
import { z } from "zod";
import type { ConnectorCategory, Severity, SocAlert } from "../types.js";

/**
 * MCP connector layer.
 *
 * Every SIEM / EDR integration is an MCP server (vendor-provided or one you write).
 * RHR SECURITY PLUS acts as the MCP *client*: it connects to each server listed in
 * connectors.json, discovers its tools, and calls the tool mapped to `alerts`
 * to pull detections into the SOC dashboard.
 */

const TransportSchema = z.discriminatedUnion("type", [
  z.object({
    type: z.literal("stdio"),
    command: z.string(),
    args: z.array(z.string()).default([]),
    // Values of the form "${ENV_NAME}" are resolved from the server's environment so secrets stay out of the file.
    env: z.record(z.string()).default({}),
  }),
  z.object({
    type: z.literal("http"),
    url: z.string().url(),
    headers: z.record(z.string()).default({}),
  }),
]);

const ConnectorSchema = z.object({
  id: z.string().regex(/^[a-z0-9-]+$/),
  name: z.string(),
  vendor: z.string().optional(),
  category: z.enum(["siem", "edr", "other"]),
  enabled: z.boolean().default(true),
  transport: TransportSchema,
  tools: z
    .object({
      /** Tool that returns recent alerts/detections. */
      alerts: z.string().optional(),
      /** Static arguments passed to the alerts tool. */
      alertsArgs: z.record(z.unknown()).default({}),
    })
    .default({}),
});
const ConfigSchema = z.object({ connectors: z.array(ConnectorSchema) });
export type ConnectorConfig = z.infer<typeof ConnectorSchema>;

export interface ConnectorStatus {
  id: string;
  name: string;
  vendor?: string;
  category: ConnectorCategory;
  transport: "stdio" | "http";
  enabled: boolean;
  state: "connected" | "disconnected" | "error" | "disabled";
  error?: string;
  tools: { name: string; description?: string }[];
  lastSync?: string;
}

const resolveEnv = (v: string) => v.replace(/\$\{([A-Z0-9_]+)\}/g, (_, k) => process.env[k] ?? "");

class ConnectorManager {
  private configs: ConnectorConfig[] = [];
  private clients = new Map<string, Client>();
  private status = new Map<string, ConnectorStatus>();

  async load(file: string) {
    if (!existsSync(file)) {
      console.log(`[mcp] No connector file at ${file} - SOC dashboard will run in demo mode.`);
      return;
    }
    const raw = JSON.parse(await readFile(file, "utf8"));
    this.configs = ConfigSchema.parse(raw).connectors;
    await Promise.all(this.configs.map((c) => this.connect(c)));
  }

  get hasLiveConnectors() {
    return [...this.status.values()].some((s) => s.state === "connected");
  }

  list(): ConnectorStatus[] {
    return this.configs.map((c) => this.status.get(c.id)!);
  }

  private baseStatus(c: ConnectorConfig): ConnectorStatus {
    return { id: c.id, name: c.name, vendor: c.vendor, category: c.category, transport: c.transport.type, enabled: c.enabled, state: "disconnected", tools: [] };
  }

  async connect(c: ConnectorConfig) {
    const st = this.baseStatus(c);
    this.status.set(c.id, st);
    if (!c.enabled) {
      st.state = "disabled";
      return;
    }
    try {
      const transport =
        c.transport.type === "stdio"
          ? new StdioClientTransport({
              command: c.transport.command,
              args: c.transport.args,
              env: { ...(process.env as Record<string, string>), ...Object.fromEntries(Object.entries(c.transport.env).map(([k, v]) => [k, resolveEnv(v)])) },
            })
          : new StreamableHTTPClientTransport(new URL(c.transport.url), {
              requestInit: { headers: Object.fromEntries(Object.entries(c.transport.headers).map(([k, v]) => [k, resolveEnv(v)])) },
            });
      const client = new Client({ name: "rhr-security-plus", version: "0.1.0" });
      await client.connect(transport);
      const { tools } = await client.listTools();
      this.clients.set(c.id, client);
      st.tools = tools.map((t) => ({ name: t.name, description: t.description }));
      st.state = "connected";
      console.log(`[mcp] ${c.name}: connected (${tools.length} tools)`);
    } catch (err) {
      st.state = "error";
      st.error = err instanceof Error ? err.message : String(err);
      console.error(`[mcp] ${c.name}: ${st.error}`);
    }
  }

  async reconnect(id: string) {
    const c = this.configs.find((x) => x.id === id);
    if (!c) throw new Error(`Unknown connector ${id}`);
    await this.clients.get(id)?.close().catch(() => undefined);
    this.clients.delete(id);
    await this.connect(c);
    return this.status.get(id)!;
  }

  async callTool(id: string, tool: string, args: Record<string, unknown> = {}) {
    const client = this.clients.get(id);
    if (!client) throw new Error(`Connector ${id} is not connected`);
    const st = this.status.get(id)!;
    if (!st.tools.some((t) => t.name === tool)) throw new Error(`Tool ${tool} is not exposed by ${id}`);
    const res = await client.callTool({ name: tool, arguments: args });
    st.lastSync = new Date().toISOString();
    return res;
  }

  /** Pull alerts from every connected connector that maps an `alerts` tool, normalised to SocAlert. */
  async fetchAlerts(): Promise<SocAlert[]> {
    const results = await Promise.allSettled(
      this.configs
        .filter((c) => c.tools.alerts && this.clients.has(c.id))
        .map(async (c) => {
          const res = await this.callTool(c.id, c.tools.alerts!, c.tools.alertsArgs);
          return normaliseAlerts(c, extractPayload(res));
        }),
    );
    return results.flatMap((r) => (r.status === "fulfilled" ? r.value : []));
  }

  async closeAll() {
    await Promise.all([...this.clients.values()].map((c) => c.close().catch(() => undefined)));
  }
}

/** MCP tool results are content blocks; prefer structuredContent, else parse the first JSON text block. */
function extractPayload(res: unknown): unknown {
  const r = res as { structuredContent?: unknown; content?: { type: string; text?: string }[] };
  if (r.structuredContent) return r.structuredContent;
  const text = r.content?.find((b) => b.type === "text")?.text;
  if (!text) return [];
  try {
    return JSON.parse(text);
  } catch {
    return [];
  }
}

const SEVERITIES: Severity[] = ["critical", "high", "medium", "low", "info"];
function toSeverity(v: unknown): Severity {
  if (typeof v === "number") return v >= 9 ? "critical" : v >= 7 ? "high" : v >= 4 ? "medium" : v > 0 ? "low" : "info";
  const s = String(v ?? "").toLowerCase();
  return (SEVERITIES.find((x) => s.startsWith(x)) ?? (s === "severe" ? "high" : "medium")) as Severity;
}

/** Best-effort mapping of vendor alert shapes (Splunk, Elastic, Sentinel, Wazuh, CrowdStrike, Defender, SentinelOne...). */
function normaliseAlerts(c: ConnectorConfig, payload: unknown): SocAlert[] {
  const p = payload as Record<string, unknown>;
  const rows = (Array.isArray(payload) ? payload : (p?.alerts ?? p?.results ?? p?.items ?? p?.data ?? [])) as Record<string, unknown>[];
  if (!Array.isArray(rows)) return [];
  return rows.slice(0, 500).map((a, i) => ({
    id: `${c.id}-${String(a.id ?? a.alert_id ?? a._id ?? i)}`,
    source: c.id,
    sourceName: c.name,
    category: c.category,
    title: String(a.title ?? a.name ?? a.rule_name ?? a.description ?? "Untitled alert"),
    severity: toSeverity(a.severity ?? a.priority ?? a.level ?? a.risk_score),
    host: (a.host ?? a.hostname ?? a.device_name) as string | undefined,
    user: (a.user ?? a.username) as string | undefined,
    mitreTactic: (a.mitre_tactic ?? a.tactic) as string | undefined,
    status: "new",
    timestamp: String(a.timestamp ?? a.created_at ?? a["@timestamp"] ?? new Date().toISOString()),
  }));
}

export const connectors = new ConnectorManager();
