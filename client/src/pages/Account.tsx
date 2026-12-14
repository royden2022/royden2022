import { useState, type FormEvent } from "react";
import { Card } from "../components/ui";
import { api } from "../lib/api";
import { ROLE_LABELS, useAuth, type User } from "../lib/auth";

const RULES = "At least 12 characters, mixing at least three of: lowercase, uppercase, digits, symbols.";

export function ChangePasswordForm({ onDone }: { onDone?: () => void }) {
  const { setUser } = useAuth();
  const [msg, setMsg] = useState<{ ok: boolean; text: string }>();

  async function submit(e: FormEvent<HTMLFormElement>) {
    e.preventDefault();
    const form = e.currentTarget;
    const fd = new FormData(form);
    if (fd.get("newPassword") !== fd.get("confirm")) return setMsg({ ok: false, text: "New passwords do not match" });
    try {
      const u = await api<User>("/auth/password", { method: "POST", body: JSON.stringify({ currentPassword: fd.get("currentPassword"), newPassword: fd.get("newPassword") }) });
      form.reset();
      setMsg({ ok: true, text: "Password changed. Other sessions were signed out." });
      setUser(u);
      onDone?.();
    } catch (err) {
      setMsg({ ok: false, text: (err as Error).message });
    }
  }

  return (
    <form className="form narrow" onSubmit={submit}>
      <label>Current password<input type="password" name="currentPassword" autoComplete="current-password" required /></label>
      <label>New password<input type="password" name="newPassword" autoComplete="new-password" required minLength={12} /></label>
      <label>Confirm new password<input type="password" name="confirm" autoComplete="new-password" required minLength={12} /></label>
      <p className="muted small">{RULES}</p>
      {msg && <p className={msg.ok ? "success small" : "error small"} role="status">{msg.text}</p>}
      <div><button type="submit">Change password</button></div>
    </form>
  );
}

export default function Account() {
  const { user } = useAuth();
  if (!user) return null;
  return (
    <>
      <div className="page-head"><h1>My account</h1></div>
      <div className="grid two">
        <Card title="Profile">
          <ul className="kv">
            <li><span>Name</span><b>{user.name}</b></li>
            <li><span>Email</span><b>{user.email}</b></li>
            <li><span>Role</span><b>{ROLE_LABELS[user.role]}</b></li>
            <li><span>Permissions</span><b className="small">{user.permissions.length ? user.permissions.join(", ") : "Read-only"}</b></li>
          </ul>
        </Card>
        <Card title="Change password"><ChangePasswordForm /></Card>
      </div>
    </>
  );
}

/** Shown instead of the app until a temporary password is replaced. */
export function ForcePasswordChange() {
  const { user, logout } = useAuth();
  return (
    <div className="auth-screen">
      <div className="auth-card wide">
        <h1>Set a new password</h1>
        <p className="muted">Signed in as <b>{user?.email}</b>. You are using a temporary password and must choose a new one before continuing.</p>
        <ChangePasswordForm />
        <button className="link" onClick={logout}>Sign out</button>
      </div>
    </div>
  );
}
