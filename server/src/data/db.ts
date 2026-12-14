import Database from "better-sqlite3";
import { mkdirSync } from "node:fs";
import path from "node:path";

/**
 * SQLite database (single file, WAL mode). The SQL is plain and portable, so moving
 * to PostgreSQL later means swapping this module, not the routes.
 */
const DB_FILE = process.env.RHR_DB_FILE ?? "./data/rhr.db";
if (DB_FILE !== ":memory:") mkdirSync(path.dirname(path.resolve(DB_FILE)), { recursive: true });

export const db = new Database(DB_FILE);
db.pragma("journal_mode = WAL");
db.pragma("foreign_keys = ON");

const MIGRATIONS: string[] = [
  `
  CREATE TABLE users (
    id TEXT PRIMARY KEY,
    email TEXT NOT NULL UNIQUE COLLATE NOCASE,
    name TEXT NOT NULL,
    password_hash TEXT NOT NULL,
    role TEXT NOT NULL CHECK (role IN ('admin','risk_assessor','soc_analyst','pentester','viewer')),
    active INTEGER NOT NULL DEFAULT 1,
    must_change_password INTEGER NOT NULL DEFAULT 0,
    created_at TEXT NOT NULL,
    last_login_at TEXT
  );
  CREATE TABLE sessions (
    token_hash TEXT PRIMARY KEY,
    user_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    created_at TEXT NOT NULL,
    expires_at TEXT NOT NULL,
    ip TEXT,
    user_agent TEXT
  );
  CREATE INDEX sessions_user ON sessions(user_id);

  CREATE TABLE risks (
    id TEXT PRIMARY KEY,
    title TEXT NOT NULL,
    asset TEXT NOT NULL,
    category TEXT NOT NULL,
    likelihood INTEGER NOT NULL CHECK (likelihood BETWEEN 1 AND 5),
    impact INTEGER NOT NULL CHECK (impact BETWEEN 1 AND 5),
    owner TEXT NOT NULL,
    status TEXT NOT NULL,
    treatment TEXT NOT NULL DEFAULT '',
    due_date TEXT,
    created_at TEXT NOT NULL,
    created_by TEXT REFERENCES users(id) ON DELETE SET NULL,
    updated_at TEXT
  );

  CREATE TABLE engagements (
    id TEXT PRIMARY KEY,
    name TEXT NOT NULL,
    client TEXT NOT NULL,
    type TEXT NOT NULL,
    scope TEXT NOT NULL DEFAULT '[]', -- JSON array
    status TEXT NOT NULL,
    start_date TEXT NOT NULL,
    end_date TEXT,
    lead TEXT NOT NULL,
    created_by TEXT REFERENCES users(id) ON DELETE SET NULL
  );
  CREATE TABLE findings (
    id TEXT PRIMARY KEY,
    engagement_id TEXT NOT NULL REFERENCES engagements(id) ON DELETE CASCADE,
    title TEXT NOT NULL,
    severity TEXT NOT NULL,
    cvss REAL NOT NULL,
    cwe TEXT,
    affected TEXT NOT NULL,
    status TEXT NOT NULL,
    recommendation TEXT NOT NULL DEFAULT '',
    discovered_at TEXT NOT NULL,
    created_by TEXT REFERENCES users(id) ON DELETE SET NULL
  );
  CREATE INDEX findings_engagement ON findings(engagement_id);

  -- Triage state for alerts that live in external SIEM/EDR systems.
  CREATE TABLE alert_triage (
    alert_id TEXT PRIMARY KEY,
    status TEXT NOT NULL,
    note TEXT,
    updated_by TEXT REFERENCES users(id) ON DELETE SET NULL,
    updated_at TEXT NOT NULL
  );

  CREATE TABLE audit_log (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    at TEXT NOT NULL,
    user_id TEXT,
    user_email TEXT,
    action TEXT NOT NULL,
    entity TEXT,
    entity_id TEXT,
    details TEXT,
    ip TEXT
  );
  CREATE INDEX audit_at ON audit_log(at);
  `,
  // v2: narrative fields for VAPT reports
  `
  ALTER TABLE findings ADD COLUMN description TEXT NOT NULL DEFAULT '';
  ALTER TABLE findings ADD COLUMN evidence TEXT NOT NULL DEFAULT '';
  ALTER TABLE engagements ADD COLUMN summary TEXT NOT NULL DEFAULT '';
  `,
];

// Apply pending migrations, tracked by SQLite's user_version.
const current = db.pragma("user_version", { simple: true }) as number;
for (let v = current; v < MIGRATIONS.length; v++) {
  db.transaction(() => {
    db.exec(MIGRATIONS[v]);
    db.pragma(`user_version = ${v + 1}`);
  })();
}

export const now = () => new Date().toISOString();
