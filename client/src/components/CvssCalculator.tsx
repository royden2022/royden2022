import { useMemo, useState } from "react";
import { baseScore, CVSS_METRICS, formatVector, METRIC_ORDER, parseVector, severityOf, type CvssMetric, type CvssVector } from "../lib/cvss";
import { SevBadge } from "./ui";

const DEFAULT: CvssVector = { AV: "N", AC: "L", PR: "N", UI: "N", S: "U", C: "N", I: "N", A: "N" };

const HELP: Record<CvssMetric, string> = {
  AV: "How close does the attacker need to be? Network = remotely over the internet.",
  AC: "Are there conditions outside the attacker's control? High = needs special timing or setup.",
  PR: "What access must the attacker already have before attacking?",
  UI: "Does a victim have to do something, such as click a link?",
  S: "Can the attack affect components beyond the vulnerable one (e.g. XSS reaching the user's browser)?",
  C: "Impact on confidentiality: how much data can be read?",
  I: "Impact on integrity: how much data can be changed?",
  A: "Impact on availability: can the service be disrupted?",
};

/**
 * Interactive CVSS v3.1 base-score calculator. Renders hidden `cvss` and `cvssVector`
 * form fields so it can sit inside a normal <form>.
 */
export function CvssCalculator({ initial, onChange, name = true }: { initial?: string; onChange?: (vector: string, score: number) => void; name?: boolean }) {
  const [v, setV] = useState<CvssVector>(() => (initial && parseVector(initial)) || DEFAULT);
  const [paste, setPaste] = useState("");
  const vector = formatVector(v);
  const score = useMemo(() => baseScore(v), [v]);

  const set = (next: CvssVector) => {
    setV(next);
    onChange?.(formatVector(next), baseScore(next));
  };

  return (
    <div className="cvss">
      <div className="cvss-head">
        <div>
          <div className="cvss-score">{score.toFixed(1)}</div>
          <SevBadge sev={severityOf(score)} />
        </div>
        <div className="cvss-vector">
          <code>{vector}</code>
          <div className="row gap">
            <input placeholder="Paste a CVSS:3.1/… vector" value={paste} onChange={(e) => setPaste(e.target.value)} aria-label="Paste vector" />
            <button type="button" className="secondary sm" onClick={() => { const p = parseVector(paste); if (p) { set(p); setPaste(""); } }} disabled={!parseVector(paste)}>
              Apply
            </button>
          </div>
        </div>
      </div>
      <div className="cvss-grid">
        {METRIC_ORDER.map((m) => (
          <div key={m} className="cvss-metric" title={HELP[m]}>
            <div className="cvss-label">{CVSS_METRICS[m].name} <span className="muted">({m})</span></div>
            <div className="seg" role="radiogroup" aria-label={CVSS_METRICS[m].name}>
              {Object.entries(CVSS_METRICS[m].values).map(([code, [label]]) => (
                <button
                  type="button"
                  key={code}
                  role="radio"
                  aria-checked={v[m] === code}
                  className={v[m] === code ? "on" : ""}
                  onClick={() => set({ ...v, [m]: code } as CvssVector)}
                >
                  {label}
                </button>
              ))}
            </div>
            <div className="muted small">{HELP[m]}</div>
          </div>
        ))}
      </div>
      {name && (
        <>
          <input type="hidden" name="cvss" value={score} />
          <input type="hidden" name="cvssVector" value={vector} />
        </>
      )}
    </div>
  );
}
