import { StrictMode } from "react";
import { createRoot } from "react-dom/client";
import { BrowserRouter, Navigate, NavLink, Route, Routes } from "react-router-dom";
import Overview from "./pages/Overview";
import RiskAssessment from "./pages/RiskAssessment";
import Soc from "./pages/Soc";
import Vapt from "./pages/Vapt";
import Connectors from "./pages/Connectors";
import Login from "./pages/Login";
import Users from "./pages/Users";
import AuditLog from "./pages/AuditLog";
import Account, { ForcePasswordChange } from "./pages/Account";
import Training from "./pages/Training";
import Exercise from "./pages/Exercise";
import { AiProvider } from "./components/AiExplain";
import { Logo } from "./components/Logo";
import { AuthProvider, ROLE_LABELS, useAuth, type Permission } from "./lib/auth";
import "./styles.css";

const NAV: { to: string; label: string; icon: string; perm?: Permission }[] = [
  { to: "/", label: "Overview", icon: "◎" },
  { to: "/risk", label: "Risk Assessment", icon: "⚖" },
  { to: "/soc", label: "SOC Dashboard", icon: "◉" },
  { to: "/vapt", label: "VAPT & Pen Testing", icon: "⌖" },
  { to: "/training", label: "Training Center", icon: "★", perm: "training:take" },
  { to: "/connectors", label: "MCP Connectors", icon: "⇄" },
  { to: "/users", label: "Users & Roles", icon: "☺", perm: "users:manage" },
  { to: "/audit", label: "Audit Log", icon: "☰", perm: "audit:read" },
];

function Shell() {
  const { user, logout, can } = useAuth();
  if (user === undefined) return <div className="auth-screen muted">Loading…</div>;
  if (user === null) return <Login />;
  if (user.mustChangePassword) return <ForcePasswordChange />;

  return (
    <AiProvider>
    <div className="shell">
      <aside className="sidebar">
        <div className="brand">
          <Logo />
          <div>
            <div className="brand-name">RHR SECURITY</div>
            <div className="brand-plus">PLUS</div>
          </div>
        </div>
        <nav>
          {NAV.filter((n) => !n.perm || can(n.perm)).map((n) => (
            <NavLink key={n.to} to={n.to} end={n.to === "/"}>
              <span className="nav-icon" aria-hidden>{n.icon}</span>
              {n.label}
            </NavLink>
          ))}
        </nav>
        <div className="sidebar-foot">
          <NavLink to="/account" className="user-chip">
            <span className="avatar" aria-hidden>{user.name.slice(0, 1).toUpperCase()}</span>
            <span>
              <span className="user-name">{user.name}</span>
              <span className="muted small">{ROLE_LABELS[user.role]}</span>
            </span>
          </NavLink>
          <button className="secondary sm" onClick={logout}>Sign out</button>
          <div className="muted small">Cyber Security Assessment Platform · v0.3</div>
        </div>
      </aside>
      <main className="content">
        <Routes>
          <Route path="/" element={<Overview />} />
          <Route path="/risk" element={<RiskAssessment />} />
          <Route path="/soc" element={<Soc />} />
          <Route path="/vapt" element={<Vapt />} />
          <Route path="/connectors" element={<Connectors />} />
          <Route path="/account" element={<Account />} />
          {can("training:take") && <Route path="/training" element={<Training />} />}
          {can("training:take") && <Route path="/training/:id" element={<Exercise />} />}
          {can("users:manage") && <Route path="/users" element={<Users />} />}
          {can("audit:read") && <Route path="/audit" element={<AuditLog />} />}
          <Route path="*" element={<Navigate to="/" replace />} />
        </Routes>
      </main>
    </div>
    </AiProvider>
  );
}

createRoot(document.getElementById("root")!).render(
  <StrictMode>
    <BrowserRouter>
      <AuthProvider>
        <Shell />
      </AuthProvider>
    </BrowserRouter>
  </StrictMode>,
);
