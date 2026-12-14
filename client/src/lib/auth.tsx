import { createContext, useCallback, useContext, useEffect, useState, type ReactNode } from "react";
import { api, UNAUTHORIZED_EVENT } from "./api";

export type Role = "admin" | "instructor" | "risk_assessor" | "soc_analyst" | "pentester" | "trainee" | "viewer";
export type Permission = "risk:write" | "soc:write" | "vapt:write" | "connectors:manage" | "users:manage" | "audit:read" | "training:manage" | "training:take";

export interface User {
  id: string;
  email: string;
  name: string;
  role: Role;
  mustChangePassword: boolean;
  permissions: Permission[];
}

export const ROLE_LABELS: Record<Role, string> = {
  admin: "Administrator",
  instructor: "Instructor",
  risk_assessor: "Risk Assessor",
  soc_analyst: "SOC Analyst",
  pentester: "Penetration Tester",
  trainee: "Trainee",
  viewer: "Viewer (read-only)",
};

interface AuthState {
  user: User | null | undefined; // undefined = still checking
  login: (email: string, password: string) => Promise<void>;
  logout: () => Promise<void>;
  setUser: (u: User) => void;
  can: (p: Permission) => boolean;
}

const AuthContext = createContext<AuthState | null>(null);

export function AuthProvider({ children }: { children: ReactNode }) {
  const [user, setUser] = useState<User | null>();

  useEffect(() => {
    api<User>("/auth/me").then(setUser, () => setUser(null));
    const onUnauthorized = () => setUser(null);
    window.addEventListener(UNAUTHORIZED_EVENT, onUnauthorized);
    return () => window.removeEventListener(UNAUTHORIZED_EVENT, onUnauthorized);
  }, []);

  const login = useCallback(async (email: string, password: string) => {
    setUser(await api<User>("/auth/login", { method: "POST", body: JSON.stringify({ email, password }) }));
  }, []);
  const logout = useCallback(async () => {
    await api("/auth/logout", { method: "POST" }).catch(() => undefined);
    setUser(null);
  }, []);
  const can = useCallback((p: Permission) => !!user?.permissions.includes(p), [user]);

  return <AuthContext.Provider value={{ user, login, logout, setUser, can }}>{children}</AuthContext.Provider>;
}

export function useAuth() {
  const ctx = useContext(AuthContext);
  if (!ctx) throw new Error("useAuth must be used inside AuthProvider");
  return ctx;
}
