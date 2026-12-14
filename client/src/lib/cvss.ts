/**
 * CVSS v3.1 base score calculator (FIRST specification, section 7 and Appendix A).
 * Copy of server/src/cvss.ts (tested there) — keep the two identical. The server recomputes every stored score.
 */

export const CVSS_METRICS = {
  AV: { name: "Attack Vector", values: { N: ["Network", 0.85], A: ["Adjacent", 0.62], L: ["Local", 0.55], P: ["Physical", 0.2] } },
  AC: { name: "Attack Complexity", values: { L: ["Low", 0.77], H: ["High", 0.44] } },
  PR: { name: "Privileges Required", values: { N: ["None", 0.85], L: ["Low", 0.62], H: ["High", 0.27] } },
  UI: { name: "User Interaction", values: { N: ["None", 0.85], R: ["Required", 0.62] } },
  S: { name: "Scope", values: { U: ["Unchanged", 0], C: ["Changed", 0] } },
  C: { name: "Confidentiality", values: { H: ["High", 0.56], L: ["Low", 0.22], N: ["None", 0] } },
  I: { name: "Integrity", values: { H: ["High", 0.56], L: ["Low", 0.22], N: ["None", 0] } },
  A: { name: "Availability", values: { H: ["High", 0.56], L: ["Low", 0.22], N: ["None", 0] } },
} as const;

export type CvssMetric = keyof typeof CVSS_METRICS;
export type CvssVector = { [K in CvssMetric]: keyof (typeof CVSS_METRICS)[K]["values"] };
export const METRIC_ORDER = Object.keys(CVSS_METRICS) as CvssMetric[];

/** Round up to one decimal, avoiding floating-point artefacts (spec Appendix A). */
export function roundUp(x: number) {
  const i = Math.round(x * 100000);
  return i % 10000 === 0 ? i / 100000 : (Math.floor(i / 10000) + 1) / 10;
}

export function parseVector(s: string): CvssVector | null {
  const m = /^CVSS:3\.[01]\/(.+)$/.exec(s.trim());
  if (!m) return null;
  const parts = Object.fromEntries(m[1].split("/").map((p) => p.split(":")));
  for (const k of METRIC_ORDER) {
    if (!(parts[k] in CVSS_METRICS[k].values)) return null;
  }
  if (Object.keys(parts).length !== METRIC_ORDER.length) return null;
  return parts as CvssVector;
}

export const formatVector = (v: CvssVector) => "CVSS:3.1/" + METRIC_ORDER.map((k) => `${k}:${v[k]}`).join("/");

export function baseScore(v: CvssVector) {
  const w = <K extends CvssMetric>(k: K) => (CVSS_METRICS[k].values as Record<string, readonly [string, number]>)[v[k] as string][1];
  const changed = v.S === "C";
  const pr = v.PR === "L" ? (changed ? 0.68 : 0.62) : v.PR === "H" ? (changed ? 0.5 : 0.27) : 0.85;
  const iss = 1 - (1 - w("C")) * (1 - w("I")) * (1 - w("A"));
  const impact = changed ? 7.52 * (iss - 0.029) - 3.25 * Math.pow(iss - 0.02, 15) : 6.42 * iss;
  const exploitability = 8.22 * w("AV") * w("AC") * pr * w("UI");
  if (impact <= 0) return 0;
  return changed ? roundUp(Math.min(1.08 * (impact + exploitability), 10)) : roundUp(Math.min(impact + exploitability, 10));
}

export type CvssSeverity = "critical" | "high" | "medium" | "low" | "info";
export const severityOf = (score: number): CvssSeverity =>
  score >= 9 ? "critical" : score >= 7 ? "high" : score >= 4 ? "medium" : score > 0 ? "low" : "info";

/** Parse a vector string and return its score and severity, or null if it is not a valid CVSS v3.x base vector. */
export function scoreVector(s: string) {
  const v = parseVector(s);
  if (!v) return null;
  const score = baseScore(v);
  return { vector: formatVector(v), score, severity: severityOf(score) };
}
