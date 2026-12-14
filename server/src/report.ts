import PDFDocument from "pdfkit";
import type { AuthUser } from "./auth.js";
import type { Engagement, Finding, Severity } from "./types.js";

/**
 * VAPT engagement report (PDF).
 *
 * Layout: cover → contents → executive summary → scope & methodology → findings summary
 * → detailed findings → appendices. Uses the built-in Helvetica/Courier fonts, which cover
 * Latin-1 text; register a Unicode TTF with doc.registerFont() if reports need other scripts.
 */

const C = {
  text: "#191919",
  muted: "#666666",
  faint: "#999999",
  rule: "#dddddd",
  panel: "#f5f6f8",
  accent: "#1b64be",
  accentDark: "#0e3d7e",
};
const SEV_ORDER: Severity[] = ["critical", "high", "medium", "low", "info"];
const SEV: Record<Severity, { label: string; color: string; cvss: string; meaning: string; timeline: string }> = {
  critical: { label: "Critical", color: "#dc3c3d", cvss: "9.0 - 10.0", meaning: "Trivially exploitable; leads to full compromise of systems or sensitive data.", timeline: "Immediately (within 48 hours)" },
  high: { label: "High", color: "#f18a59", cvss: "7.0 - 8.9", meaning: "Exploitation is likely and would have a serious impact on confidentiality, integrity or availability.", timeline: "Within 7 days" },
  medium: { label: "Medium", color: "#e0a100", cvss: "4.0 - 6.9", meaning: "Exploitation requires specific conditions or has a limited impact.", timeline: "Within 30 days" },
  low: { label: "Low", color: "#0a8a1d", cvss: "0.1 - 3.9", meaning: "Minor weakness; limited impact or difficult to exploit.", timeline: "Within 90 days or next maintenance cycle" },
  info: { label: "Informational", color: "#4a8fd8", cvss: "0.0", meaning: "Observation or best-practice recommendation with no direct risk.", timeline: "At discretion" },
};
const STATUS_LABEL: Record<Finding["status"], string> = { open: "Open", retest: "Pending retest", remediated: "Remediated", risk_accepted: "Risk accepted" };
const TYPE_LABEL: Record<Engagement["type"], string> = {
  vulnerability_assessment: "Vulnerability Assessment",
  penetration_test: "Penetration Test",
  web_app: "Web Application Penetration Test",
  network: "Network Penetration Test",
  cloud: "Cloud Security Assessment",
  red_team: "Red Team Engagement",
};
const METHODOLOGY: Record<Engagement["type"], string[]> = {
  vulnerability_assessment: [
    "Asset discovery and service enumeration across the agreed scope.",
    "Authenticated and unauthenticated vulnerability scanning, followed by manual validation to remove false positives.",
    "Configuration review against vendor hardening guidance and CIS Benchmarks where applicable.",
    "Risk rating of confirmed issues using CVSS v3.1.",
  ],
  penetration_test: [
    "Reconnaissance and attack-surface mapping (PTES, NIST SP 800-115).",
    "Vulnerability identification through automated tooling and manual analysis.",
    "Controlled exploitation to confirm impact, within the agreed rules of engagement.",
    "Post-exploitation analysis (privilege escalation, lateral movement) where authorised.",
    "Risk rating of confirmed issues using CVSS v3.1.",
  ],
  web_app: [
    "Testing aligned with the OWASP Web Security Testing Guide (WSTG) and OWASP Top 10.",
    "Mapping of application functionality, roles and API endpoints.",
    "Manual testing of authentication, session management, access control and business logic.",
    "Injection, cross-site scripting, deserialisation and server-side request forgery testing.",
    "Risk rating of confirmed issues using CVSS v3.1.",
  ],
  network: [
    "External and/or internal host discovery and port scanning across the agreed ranges.",
    "Service fingerprinting and identification of known vulnerabilities and weak configurations.",
    "Credential and protocol attacks against exposed services, within the rules of engagement.",
    "Controlled exploitation to confirm impact (PTES, NIST SP 800-115).",
    "Risk rating of confirmed issues using CVSS v3.1.",
  ],
  cloud: [
    "Review of identity and access management, including privileged roles and key management.",
    "Assessment of network exposure, storage access policies and encryption settings.",
    "Logging, monitoring and alerting configuration review.",
    "Comparison against CIS Foundations Benchmarks and the provider's well-architected security guidance.",
    "Risk rating of confirmed issues using CVSS v3.1.",
  ],
  red_team: [
    "Objective-based adversary emulation mapped to MITRE ATT&CK.",
    "Initial access, persistence, privilege escalation and lateral movement towards agreed objectives.",
    "Assessment of detection and response capability of the security operations team.",
    "Risk rating of confirmed issues using CVSS v3.1.",
  ],
};

// Standard PDF fonts use WinAnsi encoding: replace characters they cannot draw.
const WINANSI_EXTRA = new Set("€‚ƒ„…†‡ˆ‰Š‹ŒŽ‘’“”•–—˜™š›œžŸ");
const REPLACE: Record<string, string> = { "≥": ">=", "≤": "<=", "→": "->", "←": "<-", "×": "x", "✓": "v" };
const clean = (s: string | undefined | null) =>
  [...String(s ?? "")].map((ch) => {
    const c = ch.codePointAt(0)!;
    if (c === 10 || c === 9 || (c >= 32 && c < 127) || (c >= 160 && c <= 255) || WINANSI_EXTRA.has(ch)) return ch;
    return REPLACE[ch] ?? "?";
  }).join("");

const fmtDate = (s?: string) => (s ? new Date(s).toLocaleDateString("en-GB", { day: "2-digit", month: "long", year: "numeric" }) : "-");
const plural = (n: number, w: string) => `${n} ${w}${n === 1 ? "" : "s"}`;

export function renderEngagementReport(eng: Engagement, rawFindings: Finding[], generatedBy: AuthUser) {
  const findings = [...rawFindings].sort((a, b) => SEV_ORDER.indexOf(a.severity) - SEV_ORDER.indexOf(b.severity) || b.cvss - a.cvss);
  const ids = new Map(findings.map((f, i) => [f.id, `F-${String(i + 1).padStart(2, "0")}`]));
  const open = findings.filter((f) => f.status !== "remediated");
  const count = (list: Finding[], s: Severity) => list.filter((f) => f.severity === s).length;
  const overall: Severity = SEV_ORDER.find((s) => count(open, s) > 0 && s !== "info") ?? "low";
  const title = TYPE_LABEL[eng.type] ?? "Security Assessment";
  const generatedAt = new Date();

  const doc = new PDFDocument({
    size: "A4",
    margins: { top: 64, bottom: 64, left: 56, right: 56 },
    bufferPages: true,
    info: { Title: clean(`${title} - ${eng.name}`), Author: "RHR SECURITY PLUS", Subject: "Security assessment report - CONFIDENTIAL", Creator: "RHR SECURITY PLUS" },
  });
  const L = doc.page.margins.left;
  const W = doc.page.width - L - doc.page.margins.right;
  const bottom = () => doc.page.height - doc.page.margins.bottom;
  const pageIndex = () => {
    const r = doc.bufferedPageRange();
    return r.start + r.count - 1;
  };
  const ensure = (h: number) => {
    if (doc.y + h > bottom()) doc.addPage();
  };
  const toc: { title: string; page: number; level: number }[] = [];

  // ---------- primitives ----------
  /** Shorten a string with "..." so it fits on one line at the current font. */
  const fit = (str: string, width: number) => {
    let out = clean(str);
    if (doc.widthOfString(out) <= width) return out;
    while (out.length > 1 && doc.widthOfString(out + "...") > width) out = out.slice(0, -1);
    return out.trimEnd() + "...";
  };
  const text = (s: string, opts: PDFKit.Mixins.TextOptions & { font?: string; size?: number; color?: string; x?: number; y?: number } = {}) => {
    const { font = "Helvetica", size = 10, color = C.text, x = L, y, ...rest } = opts;
    doc.font(font).fontSize(size).fillColor(color).text(clean(s), x, y, { width: W, lineGap: 2, ...rest });
  };
  const h1 = (s: string) => {
    doc.addPage();
    toc.push({ title: s, page: pageIndex(), level: 1 });
    doc.font("Helvetica-Bold").fontSize(20).fillColor(C.accentDark).text(clean(s), L, doc.page.margins.top, { width: W });
    const y = doc.y + 6;
    doc.moveTo(L, y).lineTo(L + 48, y).lineWidth(3).strokeColor(C.accent).stroke();
    doc.y = y + 18;
  };
  const h2 = (s: string, addToToc = false) => {
    ensure(60);
    if (addToToc) toc.push({ title: s, page: pageIndex(), level: 2 });
    doc.moveDown(0.6);
    text(s, { font: "Helvetica-Bold", size: 13, color: C.text });
    doc.moveDown(0.3);
  };
  const para = (s: string, opts: { color?: string; size?: number } = {}) => {
    for (const p of clean(s).split(/\n{2,}/)) {
      const h = doc.font("Helvetica").fontSize(opts.size ?? 10).heightOfString(p, { width: W, lineGap: 2 });
      ensure(Math.min(h, 40)); // keep short paragraphs together; let long ones flow across pages
      text(p, { color: opts.color, size: opts.size });
      doc.moveDown(0.6);
    }
  };
  const bullets = (items: string[]) => {
    for (const it of items) {
      const h = doc.font("Helvetica").fontSize(10).heightOfString(clean(it), { width: W - 16, lineGap: 2 });
      ensure(h + 4);
      const y = doc.y;
      doc.circle(L + 4, y + 5.5, 1.8).fillColor(C.accent).fill();
      text(it, { x: L + 16, y, width: W - 16 });
      doc.moveDown(0.3);
    }
  };
  const sevChip = (s: Severity, x: number, y: number) => {
    const label = SEV[s].label.toUpperCase();
    doc.font("Helvetica-Bold").fontSize(8);
    const w = doc.widthOfString(label) + 14;
    doc.roundedRect(x, y, w, 15, 3).fillColor(SEV[s].color).fill();
    // Dark text on the light (yellow/orange) chips keeps the label readable.
    doc.fillColor(s === "medium" || s === "high" ? C.text : "#ffffff").text(label, x, y + 4, { width: w, align: "center", lineBreak: false });
    return w;
  };

  /** Simple table with wrapping cells; header repeats after a page break. */
  const table = (cols: { header: string; width: number; align?: "left" | "right" | "center" }[], rows: (string | { sev: Severity })[][]) => {
    const pad = 6;
    const widths = cols.map((c) => c.width * W);
    const drawHeader = () => {
      const y = doc.y;
      doc.rect(L, y, W, 20).fillColor(C.accentDark).fill();
      let x = L;
      cols.forEach((c, i) => {
        doc.font("Helvetica-Bold").fontSize(8.5).fillColor("#ffffff").text(c.header.toUpperCase(), x + pad, y + 6, { width: widths[i] - 2 * pad, align: c.align, lineBreak: false });
        x += widths[i];
      });
      doc.y = y + 20;
    };
    drawHeader();
    rows.forEach((row, r) => {
      doc.font("Helvetica").fontSize(9);
      const h = Math.max(22, ...row.map((cell, i) => (typeof cell === "string" ? doc.heightOfString(clean(cell), { width: widths[i] - 2 * pad }) + 2 * pad + 2 : 22)));
      if (doc.y + h > bottom()) {
        doc.addPage();
        drawHeader();
      }
      const y = doc.y;
      if (r % 2 === 1) doc.rect(L, y, W, h).fillColor(C.panel).fill();
      let x = L;
      row.forEach((cell, i) => {
        if (typeof cell === "string") doc.font("Helvetica").fontSize(9).fillColor(C.text).text(clean(cell), x + pad, y + pad + 1, { width: widths[i] - 2 * pad, align: cols[i].align });
        else sevChip(cell.sev, x + pad, y + 4);
        x += widths[i];
      });
      doc.moveTo(L, y + h).lineTo(L + W, y + h).lineWidth(0.5).strokeColor(C.rule).stroke();
      doc.y = y + h;
    });
    doc.x = L;
    doc.moveDown(0.8);
  };

  const keyValues = (rows: [string, string][], labelWidth = 130) => {
    for (const [k, v] of rows) {
      const h = doc.font("Helvetica").fontSize(10).heightOfString(clean(v), { width: W - labelWidth });
      ensure(h + 6);
      const y = doc.y;
      doc.font("Helvetica-Bold").fontSize(10).fillColor(C.muted).text(clean(k), L, y, { width: labelWidth - 10 });
      doc.font("Helvetica").fontSize(10).fillColor(C.text).text(clean(v), L + labelWidth, y, { width: W - labelWidth });
      doc.y = Math.max(doc.y, y + 14) + 4;
    }
  };

  // ================= Cover =================
  doc.rect(0, 0, doc.page.width, 8).fillColor(C.accent).fill();
  const logoY = 90;
  doc.save().translate(L, logoY).scale(1.6)
    .path("M16 2 4 7v8c0 7.5 5.1 13.2 12 15 6.9-1.8 12-7.5 12-15V7z").fillColor(C.accent).fill()
    .path("M16 10v12M10 16h12").lineWidth(3).lineCap("round").strokeColor("#ffffff").stroke()
    .restore();
  doc.font("Helvetica-Bold").fontSize(16).fillColor(C.text).text("RHR SECURITY", L + 64, logoY + 10, { characterSpacing: 1.5 });
  doc.font("Helvetica-Bold").fontSize(10).fillColor(C.accent).text("PLUS", L + 64, logoY + 30, { characterSpacing: 5 });

  doc.font("Helvetica").fontSize(12).fillColor(C.muted).text(clean(title).toUpperCase(), L, 250, { width: W, characterSpacing: 1 });
  doc.font("Helvetica-Bold").fontSize(28).fillColor(C.text).text(clean(eng.name), L, 272, { width: W, lineGap: 4 });
  doc.moveDown(0.4);
  doc.font("Helvetica").fontSize(14).fillColor(C.muted).text(clean(`Prepared for ${eng.client}`), { width: W });

  doc.y = 430;
  keyValues([
    ["Engagement type", title],
    ["Testing period", `${fmtDate(eng.startDate)}${eng.endDate ? ` to ${fmtDate(eng.endDate)}` : " (ongoing)"}`],
    ["Lead tester", eng.lead],
    ["Engagement status", eng.status.replace(/_/g, " ").replace(/\b\w/g, (c) => c.toUpperCase())],
    ["Report generated", `${fmtDate(generatedAt.toISOString())} by ${generatedBy.name}`],
  ]);

  const boxY = doc.page.height - 170;
  doc.rect(L, boxY, W, 74).lineWidth(1).strokeColor(SEV.critical.color).stroke();
  doc.font("Helvetica-Bold").fontSize(11).fillColor(SEV.critical.color).text("CONFIDENTIAL", L + 14, boxY + 12);
  doc.font("Helvetica").fontSize(9).fillColor(C.text).text(
    "This report contains details of security weaknesses and how they could be exploited. Distribution is restricted to the client and authorised personnel. Do not copy, forward or store it on unprotected systems.",
    L + 14, boxY + 28, { width: W - 28, lineGap: 2 },
  );

  // ================= Contents (filled in at the end) =================
  doc.addPage();
  const tocPage = pageIndex();

  // ================= Executive summary =================
  h1("1. Executive Summary");
  // Overall rating panel
  const panelY = doc.y;
  doc.rect(L, panelY, W, 70).fillColor(C.panel).fill();
  doc.rect(L, panelY, 5, 70).fillColor(SEV[overall].color).fill();
  doc.font("Helvetica").fontSize(9).fillColor(C.muted).text("OVERALL RISK RATING", L + 20, panelY + 14);
  doc.font("Helvetica-Bold").fontSize(22).fillColor(C.text).text(SEV[overall].label, L + 20, panelY + 28);
  doc.font("Helvetica").fontSize(10).fillColor(C.text).text(
    clean(`${plural(findings.length, "finding")} identified, ${open.length} not yet remediated. ${count(open, "critical")} critical and ${count(open, "high")} high severity issues remain open.`),
    L + 200, panelY + 18, { width: W - 220, lineGap: 2 },
  );
  doc.y = panelY + 88;

  para(
    eng.summary?.trim() ||
      `RHR SECURITY PLUS performed a ${title.toLowerCase()} of ${eng.client}'s systems listed in the scope section of this report. ` +
        `Testing identified ${plural(findings.length, "finding")}: ${SEV_ORDER.map((s) => `${count(findings, s)} ${SEV[s].label.toLowerCase()}`).join(", ")}. ` +
        (count(open, "critical") + count(open, "high") > 0
          ? "Critical and high severity issues should be remediated as a priority, as they expose the organisation to a realistic risk of compromise."
          : "No critical or high severity issues remain open."),
  );

  h2("Findings by severity");
  const maxCount = Math.max(1, ...SEV_ORDER.map((s) => count(findings, s)));
  ensure(SEV_ORDER.length * 22 + 10);
  for (const s of SEV_ORDER) {
    const y = doc.y;
    const n = count(findings, s);
    const o = count(open, s);
    doc.font("Helvetica-Bold").fontSize(9.5).fillColor(C.text).text(SEV[s].label, L, y + 3, { width: 90 });
    const barW = (W - 230) * (n / maxCount);
    if (n > 0) doc.rect(L + 95, y + 2, Math.max(barW, 3), 12).fillColor(SEV[s].color).fill();
    doc.font("Helvetica").fontSize(9.5).fillColor(C.text).text(`${n} total, ${o} open`, L + 95 + (W - 230) + 12, y + 3, { width: 120 });
    doc.y = y + 22;
  }
  doc.moveDown(0.5);

  const priority = open.filter((f) => f.severity === "critical" || f.severity === "high").slice(0, 5);
  if (priority.length) {
    h2("Priority actions");
    bullets(priority.map((f) => `${ids.get(f.id)} ${f.title}: ${f.recommendation || "See detailed finding."}`));
  }

  h2("Remediation status");
  table(
    [{ header: "Status", width: 0.5 }, { header: "Findings", width: 0.5, align: "right" }],
    (Object.keys(STATUS_LABEL) as Finding["status"][]).map((s) => [STATUS_LABEL[s], String(findings.filter((f) => f.status === s).length)]),
  );

  // ================= Scope & methodology =================
  h1("2. Scope and Methodology");
  h2("Scope");
  para("The following targets were authorised for testing. Systems outside this list were not tested.");
  bullets(eng.scope.length ? eng.scope : ["No scope recorded."]);
  h2("Testing period");
  para(`${fmtDate(eng.startDate)}${eng.endDate ? ` to ${fmtDate(eng.endDate)}` : " (testing ongoing at the time this report was generated)"}.`);
  h2("Methodology");
  bullets(METHODOLOGY[eng.type] ?? METHODOLOGY.penetration_test);
  h2("Limitations");
  para(
    "This assessment is a point-in-time review limited to the agreed scope, time frame and rules of engagement. It cannot guarantee that all vulnerabilities have been found. New vulnerabilities may be disclosed, and configuration changes made after testing may introduce new weaknesses.",
  );

  // ================= Findings summary =================
  h1("3. Findings Summary");
  if (findings.length === 0) para("No findings were recorded for this engagement.");
  else
    table(
      [
        { header: "ID", width: 0.09 },
        { header: "Finding", width: 0.47 },
        { header: "Severity", width: 0.17 },
        { header: "CVSS", width: 0.09, align: "right" },
        { header: "Status", width: 0.18 },
      ],
      findings.map((f) => [ids.get(f.id)!, f.title, { sev: f.severity }, f.cvss.toFixed(1), STATUS_LABEL[f.status]]),
    );

  // ================= Detailed findings =================
  if (findings.length) {
    h1("4. Detailed Findings");
    findings.forEach((f, i) => {
      if (i > 0) {
        ensure(230); // keep a finding's heading with its details
        doc.moveDown(1);
      }
      const startPage = pageIndex();
      const y = doc.y;
      const heading = `${ids.get(f.id)}  ${f.title}`;
      const hh = doc.font("Helvetica-Bold").fontSize(13).heightOfString(clean(heading), { width: W - 110 });
      toc.push({ title: `${ids.get(f.id)} ${f.title}`, page: startPage, level: 2 });
      doc.rect(L, y, 4, hh + 8).fillColor(SEV[f.severity].color).fill();
      doc.font("Helvetica-Bold").fontSize(13).fillColor(C.text).text(clean(heading), L + 12, y + 3, { width: W - 110 });
      const chipLabelW = doc.font("Helvetica-Bold").fontSize(8).widthOfString(SEV[f.severity].label.toUpperCase()) + 14;
      sevChip(f.severity, L + W - chipLabelW, y + 3);
      doc.y = y + hh + 16;
      keyValues([
        ["CVSS v3.1 score", `${f.cvss.toFixed(1)} (${SEV[f.severity].label})`],
        ...(f.cvssVector ? ([["CVSS vector", f.cvssVector]] as [string, string][]) : []),
        ["CWE", f.cwe || "-"],
        ["Affected", f.affected],
        ["Status", STATUS_LABEL[f.status]],
        ["Identified", fmtDate(f.discoveredAt)],
      ], 110);
      if (f.description) {
        h2("Description");
        para(f.description);
      }
      if (f.evidence) {
        h2("Evidence");
        // Monospace block on a grey panel; long evidence flows onto following pages without the panel.
        const ev = clean(f.evidence);
        const h = doc.font("Courier").fontSize(8.5).heightOfString(ev, { width: W - 20, lineGap: 1 });
        ensure(Math.min(h, 120) + 16);
        const by = doc.y;
        if (by + h + 16 <= bottom()) doc.rect(L, by, W, h + 14).fillColor(C.panel).fill();
        doc.font("Courier").fontSize(8.5).fillColor(C.text).text(ev, L + 10, by + 7, { width: W - 20, lineGap: 1 });
        doc.y += 10;
        doc.x = L;
      }
      h2("Recommendation");
      para(f.recommendation || "No recommendation recorded.");
      doc.moveTo(L, doc.y).lineTo(L + W, doc.y).lineWidth(0.5).strokeColor(C.rule).stroke();
    });
  }

  // ================= Appendices =================
  h1("Appendix A. Severity Ratings");
  para("Findings are rated using the CVSS v3.1 base score, adjusted where the tester judged the business context to warrant it. Suggested remediation timelines are guidance and should be aligned with the organisation's vulnerability management policy.");
  table(
    [
      { header: "Severity", width: 0.18 },
      { header: "CVSS", width: 0.13 },
      { header: "Meaning", width: 0.44 },
      { header: "Remediate", width: 0.25 },
    ],
    SEV_ORDER.map((s) => [{ sev: s }, SEV[s].cvss, SEV[s].meaning, SEV[s].timeline]),
  );
  h2("Finding status");
  table(
    [{ header: "Status", width: 0.25 }, { header: "Meaning", width: 0.75 }],
    [
      ["Open", "The issue is confirmed and has not been fixed."],
      ["Pending retest", "The client reports the issue fixed; awaiting verification by the testing team."],
      ["Remediated", "The fix was verified by retesting."],
      ["Risk accepted", "The client has formally accepted the risk without remediation."],
    ],
  );

  // ================= Contents page =================
  doc.switchToPage(tocPage);
  doc.y = doc.page.margins.top;
  doc.font("Helvetica-Bold").fontSize(20).fillColor(C.accentDark).text("Contents", L, doc.y);
  doc.moveDown(1);
  // Keep the contents to one page: main sections always appear; finding entries are trimmed if needed.
  const capacity = Math.floor((bottom() - doc.y - 5 * toc.filter((t) => t.level === 1).length) / 15);
  const level2 = toc.filter((t) => t.level === 2);
  const room = capacity - toc.filter((t) => t.level === 1).length - 1;
  const entries: typeof toc = [];
  if (level2.length <= room + 1) entries.push(...toc);
  else {
    let shown = 0;
    for (const t of toc) {
      if (t.level === 2 && shown >= room) {
        if (shown === room) entries.push({ title: `...and ${level2.length - room} more findings (see section 4)`, page: -1, level: 2 });
        shown++;
        continue;
      }
      if (t.level === 2) shown++;
      entries.push(t);
    }
  }
  for (const t of entries) {
    const indent = t.level === 1 ? 0 : 16;
    const y = doc.y;
    doc.font(t.level === 1 ? "Helvetica-Bold" : "Helvetica").fontSize(t.level === 1 ? 11 : 9.5).fillColor(t.level === 1 ? C.text : C.muted);
    doc.text(fit(t.title, W - indent - 50), L + indent, y, { lineBreak: false });
    if (t.page >= 0) doc.text(String(t.page + 1), L + W - 40, y, { width: 40, align: "right", lineBreak: false });
    doc.y = y + (t.level === 1 ? 20 : 15);
  }

  // ================= Header & footer on every page but the cover =================
  const range = doc.bufferedPageRange();
  for (let i = range.start + 1; i < range.start + range.count; i++) {
    doc.switchToPage(i);
    const saved = doc.page.margins.bottom;
    doc.page.margins.bottom = 0; // allow drawing in the margin without triggering a new page
    doc.font("Helvetica").fontSize(8).fillColor(C.faint);
    doc.text(fit(`RHR SECURITY PLUS  |  ${eng.name}`, W * 0.68), L, 32, { lineBreak: false });
    doc.font("Helvetica-Bold").fillColor(SEV.critical.color).text("CONFIDENTIAL", L + W * 0.7, 32, { width: W * 0.3, align: "right", lineBreak: false });
    doc.moveTo(L, 46).lineTo(L + W, 46).lineWidth(0.5).strokeColor(C.rule).stroke();
    const fy = doc.page.height - 40;
    doc.font("Helvetica").fontSize(8).fillColor(C.faint);
    doc.text(fit(`${eng.client}  |  Generated ${fmtDate(generatedAt.toISOString())}`, W * 0.68), L, fy, { lineBreak: false });
    doc.text(`Page ${i + 1} of ${range.count}`, L + W * 0.7, fy, { width: W * 0.3, align: "right", lineBreak: false });
    doc.page.margins.bottom = saved;
  }

  doc.end();
  return doc;
}
