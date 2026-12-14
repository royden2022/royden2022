import { StrictMode } from "react";
import { createRoot } from "react-dom/client";
import { BrowserRouter, NavLink, Route, Routes } from "react-router-dom";
import Overview from "./pages/Overview";
import RiskAssessment from "./pages/RiskAssessment";
import Soc from "./pages/Soc";
import Vapt from "./pages/Vapt";
import Connectors from "./pages/Connectors";
import "./styles.css";

const NAV = [
  { to: "/", label: "Overview", icon: "◎" },
  { to: "/risk", label: "Risk Assessment", icon: "⚖" },
  { to: "/soc", label: "SOC Dashboard", icon: "◉" },
  { to: "/vapt", label: "VAPT & Pen Testing", icon: "⌖" },
  { to: "/connectors", label: "MCP Connectors", icon: "⇄" },
];

function App() {
  return (
    <div className="shell">
      <aside className="sidebar">
        <div className="brand">
          <svg viewBox="0 0 32 32" width="30" height="30" aria-hidden>
            <path d="M16 2 4 7v8c0 7.5 5.1 13.2 12 15 6.9-1.8 12-7.5 12-15V7z" fill="var(--accent)" />
            <path d="M16 10v12M10 16h12" stroke="#fff" strokeWidth="3" strokeLinecap="round" />
          </svg>
          <div>
            <div className="brand-name">RHR SECURITY</div>
            <div className="brand-plus">PLUS</div>
          </div>
        </div>
        <nav>
          {NAV.map((n) => (
            <NavLink key={n.to} to={n.to} end={n.to === "/"}>
              <span className="nav-icon" aria-hidden>{n.icon}</span>
              {n.label}
            </NavLink>
          ))}
        </nav>
        <div className="sidebar-foot muted small">Cyber Security Assessment Platform · v0.1</div>
      </aside>
      <main className="content">
        <Routes>
          <Route path="/" element={<Overview />} />
          <Route path="/risk" element={<RiskAssessment />} />
          <Route path="/soc" element={<Soc />} />
          <Route path="/vapt" element={<Vapt />} />
          <Route path="/connectors" element={<Connectors />} />
        </Routes>
      </main>
    </div>
  );
}

createRoot(document.getElementById("root")!).render(
  <StrictMode>
    <BrowserRouter>
      <App />
    </BrowserRouter>
  </StrictMode>,
);
