# RHR SECURITY PLUS

Cyber security assessment dashboard covering three services:

| Service | What it does |
|---|---|
| **Risk Assessment** | Risk register scored on a 5×5 likelihood × impact matrix, interactive heat map, treatment tracking. |
| **SOC Dashboard** | Alert queue aggregated from SIEM and EDR platforms through **MCP connectors**, severity and MITRE ATT&CK breakdowns, auto-refresh. |
| **VAPT & Pen Testing** | Engagements (scope, type, lead, status) and findings rated by CVSS v3.1, with CWE, description, evidence and remediation status. One-click **PDF report** per engagement. |

## Stack

- `server/` — Node.js + Express + TypeScript API, SQLite database (`better-sqlite3`), MCP client (`@modelcontextprotocol/sdk`), Zod validation
- `client/` — React + Vite + TypeScript dashboard (dark SOC theme)

## Getting started

```bash
npm install
npm run dev          # API on :4000, dashboard on http://localhost:5173
```

On first start the API creates the database (`server/data/rhr.db`) and a first administrator, `admin@rhr.local`, and prints a **one-time temporary password** to the console. Sign in with it and you will be asked to choose a new password. Set `RHR_ADMIN_EMAIL` / `RHR_ADMIN_PASSWORD` to choose these yourself. See `server/.env.example` for all settings.

Without any connector configured the SOC page runs on **demo data**. Production build: `npm run build && npm start` (the API then serves the dashboard on :4000).

## VAPT PDF reports

Select an engagement on the VAPT page and click **Download PDF report** (or `GET /api/engagements/:id/report.pdf`). The report is generated on the server with PDFKit and contains:

1. Cover page with engagement details and a confidentiality notice
2. Contents with page numbers
3. Executive summary — overall risk rating (highest open severity), findings by severity, priority actions and remediation status. Uses the summary written on the engagement, or writes one from the findings if it is blank
4. Scope and methodology — authorised targets, testing period, methodology for the engagement type (OWASP WSTG, PTES, NIST SP 800-115, CIS, MITRE ATT&CK), limitations
5. Findings summary table (IDs F-01, F-02, … ordered by severity and CVSS)
6. Detailed findings — CVSS, CWE, affected asset, status, description, evidence and recommendation
7. Appendix — severity definitions with suggested remediation timelines, and status definitions

Every page carries a CONFIDENTIAL header and a page X of Y footer. Any signed-in user who can see the findings can download the report, and each download is written to the audit log. The built-in fonts cover Latin text (including ñ, é); characters from other scripts print as "?" unless a Unicode font is registered in `server/src/report.ts`.

## Users, roles and security

Every signed-in user can view all dashboards; the role decides what they can change. Permissions are enforced by the API, and the UI hides controls the user can't use.

| Role | Can change |
|---|---|
| Administrator | Everything, plus users, MCP connectors and the audit log |
| Risk Assessor | Risk register |
| SOC Analyst | Alert triage status |
| Penetration Tester | VAPT engagements and findings |
| Viewer | Nothing (read-only) |

- Passwords: scrypt-hashed; at least 12 characters mixing three of lower/upper/digit/symbol. New users and admin resets get a temporary password that must be changed at first sign-in.
- Sessions: random token in an `HttpOnly`, `SameSite=Strict` cookie (`Secure` when `NODE_ENV=production`); only a SHA-256 hash is stored. Default lifetime 8 h. Changing role, disabling a user or resetting their password signs them out everywhere.
- Login throttling: 5 failed attempts per email + IP lock that pair for 15 minutes.
- The last active administrator cannot be demoted or disabled.
- Audit log: sign-ins, failed and locked-out sign-ins, denied actions, and every create/update to risks, findings, engagements, alert triage, users and connectors.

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
| POST | `/api/auth/login`, `/api/auth/logout`, `/api/auth/password`; GET `/api/auth/me` | Sign-in and own account |
| GET/POST | `/api/users`, PATCH `/api/users/:id` | User management (admin) |
| GET | `/api/audit` | Audit log (admin) |
| GET | `/api/overview` | KPIs across all services |
| GET/POST | `/api/risks`, PATCH/DELETE `/api/risks/:id` | Risk register |
| GET | `/api/soc/alerts`, PATCH `/api/soc/alerts/:id` | Aggregated alerts (`mode: live \| demo`), triage status |
| GET | `/api/connectors`, POST `/api/connectors/:id/reconnect` | Connector status |
| POST | `/api/connectors/:id/tools/:tool` | Call a connector tool directly |
| GET/POST | `/api/engagements`, PATCH `/api/engagements/:id`, POST `/api/engagements/:id/findings` | VAPT engagements & findings |
| GET | `/api/engagements/:id/report.pdf` | PDF report for an engagement |
| GET | `/api/findings?engagementId=`, PATCH `/api/findings/:id` | Findings |

All endpoints except `/api/auth/login` and `/api/health` require a session.

## Before production

- Set `NODE_ENV=production`, serve over HTTPS (behind nginx or a load balancer, with `RHR_TRUST_PROXY=1`), and set `RHR_SEED_DEMO=false` before first start.
- Back up `server/data/rhr.db` (SQLite in WAL mode). For multi-server or high-volume deployments, move to PostgreSQL; the SQL lives in `server/src/data/db.ts` and `server/src/routes.ts`.
- Login lockout counters are kept in memory, so they reset when the server restarts.
- Consider adding MFA or SSO (SAML / OIDC) for privileged roles.
