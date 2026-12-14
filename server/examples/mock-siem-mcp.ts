/**
 * Minimal MCP server that imitates a SIEM. Use it to test the connector pipeline:
 *   cp connectors.example.json connectors.json && npm run dev
 * Replace with your vendor's MCP server (or wrap its REST API in one like this).
 */
import { McpServer } from "@modelcontextprotocol/sdk/server/mcp.js";
import { StdioServerTransport } from "@modelcontextprotocol/sdk/server/stdio.js";
import { z } from "zod";

const server = new McpServer({ name: "mock-siem", version: "0.1.0" });
const rules = [
  ["Brute force against SSH", "high", "Credential Access"],
  ["Malware hash match on endpoint", "critical", "Execution"],
  ["Impossible travel sign-in", "medium", "Initial Access"],
  ["Large outbound transfer", "high", "Exfiltration"],
  ["Audit log cleared", "critical", "Defense Evasion"],
  ["New local admin created", "medium", "Persistence"],
] as const;

server.registerTool(
  "get_alerts",
  { description: "Return recent SIEM alerts", inputSchema: { limit: z.number().int().min(1).max(500).default(20) } },
  async ({ limit }) => {
    const alerts = Array.from({ length: Math.min(limit, 15) }, (_, i) => {
      const [title, severity, tactic] = rules[i % rules.length];
      return { id: `mock-${i}`, title, severity, mitre_tactic: tactic, hostname: `HOST-${100 + i}`, timestamp: new Date(Date.now() - i * 900_000).toISOString() };
    });
    return { content: [{ type: "text", text: JSON.stringify({ alerts }) }] };
  },
);

await server.connect(new StdioServerTransport());
