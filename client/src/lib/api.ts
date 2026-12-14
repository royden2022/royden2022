import { useCallback, useEffect, useState } from "react";

export type Severity = "critical" | "high" | "medium" | "low" | "info";

/** Fired when the API says the session is gone, so the app can return to the login screen. */
export const UNAUTHORIZED_EVENT = "rhr:unauthorized";

export async function api<T>(path: string, init: RequestInit = {}): Promise<T> {
  const res = await fetch(`/api${path}`, {
    ...init,
    credentials: "same-origin",
    headers: { "Content-Type": "application/json", ...init.headers },
  });
  if (res.status === 401 && !path.startsWith("/auth/login")) window.dispatchEvent(new Event(UNAUTHORIZED_EVENT));
  if (!res.ok) throw new Error((await res.json().catch(() => ({}))).error ?? res.statusText);
  return res.status === 204 ? (undefined as T) : res.json();
}

/** Tiny fetch hook with manual refresh and optional polling. */
export function useApi<T>(path: string, pollMs?: number) {
  const [data, setData] = useState<T>();
  const [error, setError] = useState<string>();
  const load = useCallback(() => api<T>(path).then((d) => (setData(d), setError(undefined)), (e: Error) => setError(e.message)), [path]);
  useEffect(() => {
    load();
    if (!pollMs) return;
    const t = setInterval(load, pollMs);
    return () => clearInterval(t);
  }, [load, pollMs]);
  return { data, error, reload: load };
}

export const SEVERITIES: Severity[] = ["critical", "high", "medium", "low", "info"];
export const fmtDate = (s?: string | null) => (s ? new Date(s).toLocaleString(undefined, { dateStyle: "medium", timeStyle: "short" }) : "—");
export const label = (s: string) => s.replace(/_/g, " ").replace(/\b\w/g, (c) => c.toUpperCase());
