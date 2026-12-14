# RHR SECURITY PLUS

Cyber security assessment dashboard covering three services:

| Service | What it does |
|---|---|
| **Risk Assessment** | Risk register scored on a 5×5 likelihood × impact matrix, interactive heat map, treatment tracking. |
| **SOC Dashboard** | Alert queue aggregated from SIEM and EDR platforms through **MCP connectors**, severity and MITRE ATT&CK breakdowns, auto-refresh. |
| **VAPT & Pen Testing** | Engagements (scope, type, lead, status) and findings rated by CVSS v3.1, with CWE and remediation status. |

## Stack

- `server/` — Node.js + Express + TypeScript API, MCP client (`@modelcontextprotocol/sdk`), Zod validation
- `client/` — React + Vite + TypeScript dashboard (dark SOC theme)

## Getting started

```bash
npm install
npm run dev          # API on :4000, dashboard on http://localhost:5173
```

Without any connector configured the SOC page runs on **demo data**. Production build: `npm run build && npm start` (the API then serves the dashboard on :4000).

## MCP connectors (SIEM / EDR)

Each SIEM or EDR integration is an MCP server; RHR SECURITY PLUS is the MCP client.

```bash
cp server/connectors.example.json server/connectors.json
```

- `transport` — `stdio` (launch a local MCP server process) or `http` (Streamable HTTP endpoint).
- `tools.alerts` — the tool that returns alerts; `tools.alertsArgs` — arguments passed to it.
- Secrets: reference environment variables as `${VAR_NAME}`; never put keys in the file. `connectors.json` is git-ignored.
- Results are normalised from common field names (`severity`/`priority`/`level`, `hostname`, `mitre_tactic`, `@timestamp`, …) — see `server/src/mcp/connectorManager.ts`.

The example config enables `mock-siem` (`server/examples/mock-siem-mcp.ts`) to exercise the full pipeline locally, and has disabled templates for Splunk, Wazuh, CrowdStrike Falcon and Microsoft Defender — point those at your vendor's MCP server.

## API

| Method | Path | |
|---|---|---|
| GET | `/api/overview` | KPIs across all services |
| GET/POST | `/api/risks`, PATCH/DELETE `/api/risks/:id` | Risk register |
| GET | `/api/soc/alerts` | Aggregated alerts (`mode: live \| demo`) |
| GET | `/api/connectors`, POST `/api/connectors/:id/reconnect` | Connector status |
| POST | `/api/connectors/:id/tools/:tool` | Call a connector tool directly |
| GET/POST | `/api/engagements`, POST `/api/engagements/:id/findings` | VAPT engagements & findings |
| GET | `/api/findings?engagementId=`, PATCH `/api/findings/:id` | Findings |

## Before production

- Data lives **in memory** (`server/src/data/store.ts`) and resets on restart — replace with a database.
- Set `RHR_API_TOKEN` (bearer auth) at minimum, and put SSO / role-based access in front; the tool-call endpoint in particular should be admin-only.
- Serve over TLS and set `RHR_CORS_ORIGIN` to your dashboard origin.
