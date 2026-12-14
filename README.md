# RHR SECURITY PLUS

Cyber security assessment dashboard covering three services:

| Service | What it does |
|---|---|
| **Risk Assessment** | Risk register scored on a 5×5 likelihood × impact matrix, interactive heat map, treatment tracking. |
| **SOC Dashboard** | Alert queue aggregated from SIEM and EDR platforms through **MCP connectors**, severity and MITRE ATT&CK breakdowns, auto-refresh. |
| **Training Center** | Realistic incident scenarios (phishing, ransomware, web breach) that load into the dashboards, scored exercises with explanations, and a leaderboard for instructors. |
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

## Training and demos

Use the **Training Center** to run classes and demos.

- **Scenarios.** An instructor or admin clicks *Load scenario* to replace the working data with a realistic incident:
  - *Phishing Campaign* (Beginner)
  - *Ransomware Outbreak "NightLock"* (Intermediate)
  - *Web Application Breach* (Advanced)

  Each loads SOC alerts, risks and (for two of them) a pentest engagement with findings. *Reset demo data* restores the default sample. Users, the audit log and exercise results are never touched.
- **Exercises.** Each scenario has a scored exercise: multiple choice, 5×5 risk rating (half credit within one step) and CVSS scoring (full credit within 0.5 in the same severity band). Answers are graded on the server and are never sent to the browser before submission. After submitting, trainees see the correct answer and an explanation for each question, and can try again.
- **Leaderboard.** Ranks by each person's best attempt per exercise. Instructors also see per-exercise percentages.
- **Roles.** *Instructor* (runs sessions, edits all services) and *Trainee* (takes exercises, read-only dashboards). All roles can take exercises.
- **CVSS v3.1 calculator.** Built into the *New finding* form and the CVSS exercise. The server recomputes the score and severity from the vector, and the vector appears in the PDF report.
- **AI tutor (Google Gemini).** Set `GEMINI_API_KEY` and an *Explain with AI* link appears on alerts, risks and findings. It explains what is happening, MITRE ATT&CK mapping, how to investigate and how to fix it.
  - The prompt is built on the server from the stored record, so the tutor can't be used as a general chatbot.
  - Answers are cached, so a class clicking the same alert costs one API call. Each user is rate-limited (default 30 new explanations per hour).
  - The tutor is told not to produce exploit code.

To prepare a training session:
1. Create an *Instructor* account and one *Trainee* account per participant (Users & Roles).
2. Before class, load the scenario.
3. Walk through the briefing on the scenario card.
4. Let trainees explore the SOC, Risk and VAPT pages, then start the exercise.
5. Show the leaderboard at the end.

## Go live on Google Cloud Run

The repository includes a `Dockerfile` and `deploy/cloudrun.sh`. In [Google Cloud Shell](https://shell.cloud.google.com), signed in to your Google account with a project that has billing enabled, run:

```bash
git clone https://github.com/royden2022/royden2022.git && cd royden2022
git checkout main
gcloud config set project YOUR_PROJECT_ID
bash deploy/cloudrun.sh
```

The script:
- enables the APIs it needs and creates a service account;
- creates a private bucket for database backups;
- asks for the first administrator password and your Gemini API key, and stores both in **Secret Manager**. It checks the key and model first, and lets you pick another model if the default has been retired;
- builds the image, deploys it to Cloud Run in `asia-southeast1` (Singapore) and prints the HTTPS URL.

How it runs on Cloud Run:
- **One instance** (`--max-instances 1`), because the app uses a single SQLite database.
- **Data persists across restarts.** Cloud Run's disk is temporary, so the app restores its database from the bucket at startup and backs it up every 2 minutes (when something changed) and on shutdown. If the restore fails, the app refuses to start rather than overwrite the backup with an empty database.
- **Scales to zero when idle**, so a demo costs very little; the first request after idle takes a few seconds. On training days, run `gcloud run services update rhr-security-plus --region asia-southeast1 --min-instances 1` and set it back to 0 afterwards.
- **Public URL with login.** The site is reachable by anyone with the link, but everything requires sign-in. Change the administrator password at first sign-in (the app requires it), and create named accounts for every participant.

To update after new commits: `git pull && bash deploy/cloudrun.sh` (existing secrets are reused). Re-running the script is also how to add a Gemini key later: `gcloud secrets delete rhr-gemini-api-key` first if you want to replace it.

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
| Instructor | Risks, alerts, VAPT, plus loading training scenarios and resetting demo data |
| Trainee | Nothing (read-only); takes exercises |
| Viewer | Nothing (read-only); can take exercises |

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
| GET | `/api/training/scenarios`, POST `/api/training/scenarios/:id/load`, POST `/api/training/reset` | Training scenarios (load/reset: instructor, admin) |
| GET | `/api/training/exercises[/:id]`, POST `/api/training/exercises/:id/attempts`, GET `/api/training/leaderboard` | Exercises and results |
| GET | `/api/ai/status`, POST `/api/ai/explain` | AI tutor (Gemini) |
| GET | `/api/findings?engagementId=`, PATCH `/api/findings/:id` | Findings |

All endpoints except `/api/auth/login` and `/api/health` require a session.

## Before production

- Set `NODE_ENV=production`, serve over HTTPS (behind nginx or a load balancer, with `RHR_TRUST_PROXY=1`), and set `RHR_SEED_DEMO=false` before first start.
- Back up `server/data/rhr.db` (SQLite in WAL mode). For multi-server or high-volume deployments, move to PostgreSQL; the SQL lives in `server/src/data/db.ts` and `server/src/routes.ts`.
- Login lockout counters are kept in memory, so they reset when the server restarts.
- Consider adding MFA or SSO (SAML / OIDC) for privileged roles.
