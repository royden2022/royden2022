import { useState, type FormEvent } from "react";
import { Card, StatusPill } from "../components/ui";
import { api, fmtDate, useApi } from "../lib/api";
import { ROLE_LABELS, useAuth, type Role } from "../lib/auth";

interface UserRow {
  id: string;
  email: string;
  name: string;
  role: Role;
  active: boolean;
  mustChangePassword: boolean;
  createdAt: string;
  lastLoginAt: string | null;
}

const ROLES = Object.keys(ROLE_LABELS) as Role[];
const ROLE_SCOPE: Record<Role, string> = {
  admin: "Everything, including users, connectors and the audit log",
  instructor: "Runs training: loads scenarios, resets demo data, sees everyone's results; can edit all services",
  risk_assessor: "Create and update risks",
  soc_analyst: "Triage SOC alerts",
  pentester: "Manage VAPT engagements and findings",
  trainee: "Takes training exercises; read-only access to dashboards",
  viewer: "Read-only access to all dashboards (can also take exercises)",
};

export default function Users() {
  const { user: me } = useAuth();
  const { data: users = [], reload, error } = useApi<UserRow[]>("/users");
  const [showForm, setShowForm] = useState(false);
  const [msg, setMsg] = useState<{ ok: boolean; text: string }>();

  const run = async (fn: () => Promise<unknown>, ok: string) => {
    try {
      await fn();
      setMsg({ ok: true, text: ok });
      reload();
    } catch (err) {
      setMsg({ ok: false, text: (err as Error).message });
    }
  };
  const patch = (id: string, body: object, ok: string) => run(() => api(`/users/${id}`, { method: "PATCH", body: JSON.stringify(body) }), ok);

  async function create(e: FormEvent<HTMLFormElement>) {
    e.preventDefault();
    const form = e.currentTarget;
    const body = JSON.stringify(Object.fromEntries(new FormData(form)));
    await run(() => api("/users", { method: "POST", body }), "User created. They must change the temporary password at first sign-in.");
    form.reset();
    setShowForm(false);
  }
  function resetPassword(u: UserRow) {
    const pw = window.prompt(`Temporary password for ${u.email} (12+ chars, mixed). They will have to change it at next sign-in.`);
    if (pw) patch(u.id, { password: pw }, `Password reset for ${u.email}. Their sessions were signed out.`);
  }

  return (
    <>
      <div className="page-head row">
        <div>
          <h1>Users &amp; Roles</h1>
          <p className="muted">Everyone can view the dashboards; roles control who can change data in each service.</p>
        </div>
        <button onClick={() => setShowForm((s) => !s)}>{showForm ? "Cancel" : "+ New user"}</button>
      </div>
      {error && <p className="error">{error}</p>}
      {msg && <p className={msg.ok ? "success" : "error"} role="status">{msg.text}</p>}

      {showForm && (
        <Card title="Create user">
          <form className="form" onSubmit={create}>
            <label>Full name<input name="name" required /></label>
            <label>Email<input name="email" type="email" required /></label>
            <label>Role<select name="role" defaultValue="viewer">{ROLES.map((r) => <option key={r} value={r}>{ROLE_LABELS[r]}</option>)}</select></label>
            <label>Temporary password<input name="password" type="text" required minLength={12} autoComplete="off" /></label>
            <div className="wide"><button type="submit">Create user</button></div>
          </form>
        </Card>
      )}

      <Card title={`Users (${users.length})`}>
        <div className="table-wrap">
          <table>
            <thead><tr><th>Name</th><th>Email</th><th>Role</th><th>Status</th><th>Last sign-in</th><th /></tr></thead>
            <tbody>
              {users.map((u) => (
                <tr key={u.id}>
                  <td>{u.name}{u.id === me?.id && <span className="muted small"> (you)</span>}</td>
                  <td>{u.email}</td>
                  <td>
                    <select value={u.role} onChange={(e) => patch(u.id, { role: e.target.value }, `Role updated for ${u.email}`)} aria-label="Role">
                      {ROLES.map((r) => <option key={r} value={r}>{ROLE_LABELS[r]}</option>)}
                    </select>
                  </td>
                  <td>
                    <StatusPill value={u.active ? "active" : "disabled"} />
                    {u.mustChangePassword && <span className="muted small"> · temp password</span>}
                  </td>
                  <td className="muted small">{fmtDate(u.lastLoginAt)}</td>
                  <td className="actions">
                    <button className="secondary sm" onClick={() => resetPassword(u)}>Reset password</button>
                    {u.id !== me?.id && (
                      <button className="secondary sm" onClick={() => patch(u.id, { active: !u.active }, `${u.email} ${u.active ? "disabled" : "enabled"}`)}>
                        {u.active ? "Disable" : "Enable"}
                      </button>
                    )}
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      </Card>

      <Card title="Roles">
        <ul className="kv">{ROLES.map((r) => <li key={r}><b>{ROLE_LABELS[r]}</b><span className="muted">{ROLE_SCOPE[r]}</span></li>)}</ul>
      </Card>
    </>
  );
}
