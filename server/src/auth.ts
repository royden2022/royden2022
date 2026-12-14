import { createHash, randomBytes, randomUUID, scrypt, timingSafeEqual } from "node:crypto";
import { promisify } from "node:util";
import type { NextFunction, Request, Response } from "express";
import { db, now } from "./data/db.js";

// ---------------- Roles & permissions ----------------
export const ROLES = ["admin", "instructor", "risk_assessor", "soc_analyst", "pentester", "trainee", "viewer"] as const;
export type Role = (typeof ROLES)[number];

export const PERMISSIONS = ["risk:write", "soc:write", "vapt:write", "connectors:manage", "users:manage", "audit:read", "training:manage", "training:take"] as const;
export type Permission = (typeof PERMISSIONS)[number];

/**
 * Every signed-in user can read all dashboards and take training exercises; roles grant write access per service.
 * Instructors run training sessions: they load scenarios (which replace the working data) and see all results.
 */
export const ROLE_PERMISSIONS: Record<Role, Permission[]> = {
  admin: [...PERMISSIONS],
  instructor: ["risk:write", "soc:write", "vapt:write", "training:manage", "training:take"],
  risk_assessor: ["risk:write", "training:take"],
  soc_analyst: ["soc:write", "training:take"],
  pentester: ["vapt:write", "training:take"],
  trainee: ["training:take"],
  viewer: ["training:take"],
};

export interface AuthUser {
  id: string;
  email: string;
  name: string;
  role: Role;
  mustChangePassword: boolean;
  permissions: Permission[];
}

declare global {
  // eslint-disable-next-line @typescript-eslint/no-namespace
  namespace Express {
    interface Request {
      user?: AuthUser;
    }
  }
}

// ---------------- Passwords (scrypt) ----------------
const scryptAsync = promisify(scrypt) as (pw: string, salt: Buffer, keylen: number, opts: object) => Promise<Buffer>;
const SCRYPT = { N: 2 ** 15, r: 8, p: 1, maxmem: 64 * 1024 * 1024 };

export async function hashPassword(pw: string) {
  const salt = randomBytes(16);
  const key = await scryptAsync(pw, salt, 64, SCRYPT);
  return `scrypt$${SCRYPT.N}$${SCRYPT.r}$${SCRYPT.p}$${salt.toString("base64")}$${key.toString("base64")}`;
}

export async function verifyPassword(pw: string, stored: string) {
  const [alg, N, r, p, salt, key] = stored.split("$");
  if (alg !== "scrypt") return false;
  const expected = Buffer.from(key, "base64");
  const got = await scryptAsync(pw, Buffer.from(salt, "base64"), expected.length, { N: +N, r: +r, p: +p, maxmem: SCRYPT.maxmem });
  return timingSafeEqual(got, expected);
}

/** Minimum policy: 12+ chars with at least three of lower/upper/digit/symbol. */
export function passwordProblem(pw: string): string | undefined {
  if (pw.length < 12) return "Password must be at least 12 characters";
  const classes = [/[a-z]/, /[A-Z]/, /\d/, /[^A-Za-z0-9]/].filter((re) => re.test(pw)).length;
  if (classes < 3) return "Password must mix at least three of: lowercase, uppercase, digits, symbols";
}

// Hash of a fixed dummy so unknown-email logins take as long as real ones.
let dummyHash: string | undefined;
export async function dummyVerify(pw: string) {
  dummyHash ??= await hashPassword(randomBytes(16).toString("hex"));
  await verifyPassword(pw, dummyHash);
}

// ---------------- Sessions ----------------
export const SESSION_COOKIE = "rhr_session";
const SESSION_HOURS = Number(process.env.RHR_SESSION_HOURS ?? 8);
const sha256 = (s: string) => createHash("sha256").update(s).digest("hex");

export function createSession(userId: string, req: Request) {
  const token = randomBytes(32).toString("base64url");
  const expires = new Date(Date.now() + SESSION_HOURS * 3_600_000);
  db.prepare("INSERT INTO sessions (token_hash, user_id, created_at, expires_at, ip, user_agent) VALUES (?,?,?,?,?,?)").run(
    sha256(token), userId, now(), expires.toISOString(), req.ip ?? null, String(req.headers["user-agent"] ?? "").slice(0, 300),
  );
  return { token, expires };
}

export function destroySession(token: string | undefined) {
  if (token) db.prepare("DELETE FROM sessions WHERE token_hash = ?").run(sha256(token));
}

export function destroyUserSessions(userId: string, exceptToken?: string) {
  db.prepare("DELETE FROM sessions WHERE user_id = ? AND token_hash != ?").run(userId, exceptToken ? sha256(exceptToken) : "");
}

export function setSessionCookie(res: Response, token: string, expires: Date) {
  res.cookie(SESSION_COOKIE, token, {
    httpOnly: true,
    sameSite: "strict",
    secure: process.env.NODE_ENV === "production",
    expires,
    path: "/",
  });
}

export function readCookie(req: Request, name: string) {
  const header = req.headers.cookie ?? "";
  for (const part of header.split(";")) {
    const [k, ...v] = part.trim().split("=");
    if (k === name) return decodeURIComponent(v.join("="));
  }
}

interface UserRow { id: string; email: string; name: string; role: Role; active: number; must_change_password: number }
export const toAuthUser = (u: UserRow): AuthUser => ({
  id: u.id, email: u.email, name: u.name, role: u.role, mustChangePassword: !!u.must_change_password, permissions: ROLE_PERMISSIONS[u.role],
});

/** Resolves the session cookie into req.user. Rejects requests without a valid session. */
export function requireAuth(req: Request, res: Response, next: NextFunction) {
  const token = readCookie(req, SESSION_COOKIE);
  if (!token) return void res.status(401).json({ error: "Not signed in" });
  const row = db
    .prepare(
      `SELECT u.id, u.email, u.name, u.role, u.active, u.must_change_password, s.expires_at
       FROM sessions s JOIN users u ON u.id = s.user_id WHERE s.token_hash = ?`,
    )
    .get(sha256(token)) as (UserRow & { expires_at: string }) | undefined;
  if (!row || !row.active || row.expires_at < now()) {
    destroySession(token);
    return void res.status(401).json({ error: "Session expired" });
  }
  req.user = toAuthUser(row);
  // Until the password is changed, only allow the endpoints needed to change it.
  if (req.user.mustChangePassword && !["/auth/me", "/auth/password", "/auth/logout"].includes(req.path)) {
    return void res.status(403).json({ error: "Password change required" });
  }
  next();
}

export const can = (user: AuthUser | undefined, perm: Permission) => !!user?.permissions.includes(perm);

export function requirePermission(perm: Permission) {
  return (req: Request, res: Response, next: NextFunction) => {
    if (can(req.user, perm)) return next();
    audit(req, "access_denied", undefined, undefined, { permission: perm, path: req.originalUrl });
    res.status(403).json({ error: `Your role does not allow this action (${perm})` });
  };
}

// ---------------- Login throttling ----------------
const failures = new Map<string, { count: number; until: number }>();
const MAX_FAILS = 5;
const LOCK_MS = 15 * 60_000;

export function loginLocked(key: string) {
  const f = failures.get(key);
  return !!f && f.count >= MAX_FAILS && f.until > Date.now();
}
export function recordLoginFailure(key: string) {
  const f = failures.get(key);
  const count = f && f.until > Date.now() ? f.count + 1 : 1;
  failures.set(key, { count, until: Date.now() + LOCK_MS });
}
export const clearLoginFailures = (key: string) => failures.delete(key);

// ---------------- Audit log ----------------
export function audit(req: Request, action: string, entity?: string, entityId?: string, details?: unknown, actor?: { id?: string; email?: string }) {
  const who = actor ?? req.user;
  db.prepare("INSERT INTO audit_log (at, user_id, user_email, action, entity, entity_id, details, ip) VALUES (?,?,?,?,?,?,?,?)").run(
    now(), who?.id ?? null, who?.email ?? null, action, entity ?? null, entityId ?? null, details === undefined ? null : JSON.stringify(details), req.ip ?? null,
  );
}

// ---------------- First admin ----------------
/** If there are no users, create the first admin from env or with a one-time random password. */
export async function bootstrapAdmin() {
  const { n } = db.prepare("SELECT COUNT(*) AS n FROM users").get() as { n: number };
  if (n > 0) return;
  const email = process.env.RHR_ADMIN_EMAIL ?? "admin@rhr.local";
  const fromEnv = process.env.RHR_ADMIN_PASSWORD;
  const password = fromEnv ?? randomBytes(12).toString("base64url") + "!9a";
  db.prepare("INSERT INTO users (id, email, name, password_hash, role, must_change_password, created_at) VALUES (?,?,?,?,?,?,?)").run(
    randomUUID(), email, "Administrator", await hashPassword(password), "admin", 1, now(),
  );
  console.log("\n================ RHR SECURITY PLUS ================");
  console.log(` First administrator created: ${email}`);
  console.log(fromEnv ? " Password: (from RHR_ADMIN_PASSWORD)" : ` Temporary password: ${password}`);
  console.log(" You will be asked to change it at first sign-in.");
  console.log("===================================================\n");
}
