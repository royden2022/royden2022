import { useState, type ReactNode } from "react";
import { label, SEVERITIES, type Severity } from "../lib/api";

const SEV_ICON: Record<Severity, string> = { critical: "▲", high: "◆", medium: "●", low: "▼", info: "i" };

/** Severity always shows icon + text, never color alone. */
export function SevBadge({ sev }: { sev: Severity }) {
  return (
    <span className={`badge sev-${sev}`}>
      <span aria-hidden>{SEV_ICON[sev]}</span> {label(sev)}
    </span>
  );
}

export function StatusPill({ value }: { value: string }) {
  return <span className={`pill st-${value}`}>{label(value)}</span>;
}

export function Card({ title, actions, children, className = "" }: { title?: ReactNode; actions?: ReactNode; children: ReactNode; className?: string }) {
  return (
    <section className={`card ${className}`}>
      {(title || actions) && (
        <header className="card-head">
          {title && <h2>{title}</h2>}
          {actions}
        </header>
      )}
      {children}
    </section>
  );
}

export function Stat({ label: l, value, sub }: { label: string; value: ReactNode; sub?: ReactNode }) {
  return (
    <div className="stat">
      <div className="stat-label">{l}</div>
      <div className="stat-value">{value}</div>
      {sub && <div className="stat-sub">{sub}</div>}
    </div>
  );
}

/**
 * Horizontal severity bars: one bar per severity (a fixed, ordered scale),
 * value printed beside each bar, hover tooltip with share of total.
 */
export function SeverityBars({ counts, levels = SEVERITIES }: { counts: Record<string, number>; levels?: Severity[] }) {
  const [hover, setHover] = useState<Severity>();
  const total = levels.reduce((s, k) => s + (counts[k] ?? 0), 0);
  const max = Math.max(1, ...levels.map((k) => counts[k] ?? 0));
  return (
    <div className="sevbars" role="table" aria-label="Count by severity">
      {levels.map((k) => {
        const v = counts[k] ?? 0;
        return (
          <div key={k} className="sevbar-row" role="row" onMouseEnter={() => setHover(k)} onMouseLeave={() => setHover(undefined)}>
            <span className="sevbar-label" role="rowheader">
              <SevBadge sev={k} />
            </span>
            <span className="sevbar-track" role="cell">
              {v > 0 && <span className={`sevbar-fill fill-${k}`} style={{ width: `${(v / max) * 100}%` }} />}
              {hover === k && (
                <span className="tooltip">
                  {label(k)}: <b>{v}</b> ({total ? Math.round((v / total) * 100) : 0}%)
                </span>
              )}
            </span>
            <span className="sevbar-value" role="cell">
              {v}
            </span>
          </div>
        );
      })}
    </div>
  );
}
