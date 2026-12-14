import type { Engagement, Finding, Risk, Severity, SocAlert } from "../types.js";

/**
 * Training content: scenarios (data loaded into the dashboards) and scored exercises.
 * All organisations, hosts, users and IP addresses are fictitious; IPs use documentation ranges.
 */

export interface ScenarioAlert {
  title: string;
  severity: Severity;
  sourceName: string;
  category: SocAlert["category"];
  host?: string;
  user?: string;
  mitreTactic?: string;
  minutesAgo: number;
}
export interface ScenarioFinding {
  title: string;
  cvssVector: string;
  cwe: string;
  affected: string;
  description: string;
  evidence: string;
  recommendation: string;
}
export interface Scenario {
  id: string;
  title: string;
  difficulty: "Beginner" | "Intermediate" | "Advanced";
  summary: string;
  /** Read aloud or shown to trainees at the start of the session. */
  briefing: string;
  objectives: string[];
  alerts: ScenarioAlert[];
  risks: Omit<Risk, "id" | "createdAt" | "status" | "dueDate">[];
  engagement?: Omit<Engagement, "id" | "startDate" | "endDate"> & { findings: ScenarioFinding[] };
  exerciseId: string;
}

export type Question =
  | { id: string; type: "choice"; prompt: string; context?: string; options: string[]; answer: number; explanation: string; points: number }
  | { id: string; type: "rating"; prompt: string; context?: string; answer: { likelihood: number; impact: number }; explanation: string; points: number }
  | { id: string; type: "cvss"; prompt: string; context?: string; answer: string; explanation: string; points: number };

export interface Exercise {
  id: string;
  scenarioId: string;
  title: string;
  description: string;
  minutes: number;
  questions: Question[];
}

// =====================================================================
// Scenarios
// =====================================================================
export const SCENARIOS: Scenario[] = [
  {
    id: "phishing-payroll",
    title: "Phishing Campaign: \"Urgent Payroll Update\"",
    difficulty: "Beginner",
    summary: "A credential-phishing email hits 37 staff. One account is taken over through MFA fatigue and starts forwarding mail outside the agency.",
    briefing:
      "08:12 — The help desk receives calls about an email titled \"Urgent: Payroll Update Required\" asking staff to re-enter their login details before payday. " +
      "Shortly after, the SIEM raises an impossible-travel alert for a finance officer, and an inbox rule appears that forwards her mail to an external address. " +
      "You are on shift in the SOC. Work out what happened, how far it went, and what to do next.",
    objectives: [
      "Recognise the signs of a phishing email and a look-alike domain",
      "Follow an account takeover from the first click to data collection",
      "Choose the right containment steps for a compromised mailbox",
      "Rate the underlying risks and the controls that would have stopped the attack",
    ],
    alerts: [
      { title: "Bulk email from look-alike domain agency-gov-ph.payroll-update.com delivered to 37 users", severity: "medium", sourceName: "Email Gateway (SIEM)", category: "siem", mitreTactic: "Initial Access", minutesAgo: 190 },
      { title: "User clicked link to credential-harvesting page (proxy category: phishing)", severity: "high", sourceName: "Web Proxy (SIEM)", category: "siem", user: "m.reyes", host: "WS-FIN-022", mitreTactic: "Initial Access", minutesAgo: 176 },
      { title: "14 MFA push requests denied, then 1 approved, for m.reyes", severity: "critical", sourceName: "Identity Provider (SIEM)", category: "siem", user: "m.reyes", mitreTactic: "Credential Access", minutesAgo: 150 },
      { title: "Impossible travel: m.reyes signed in from Manila and from a foreign VPS 18 minutes apart", severity: "high", sourceName: "Identity Provider (SIEM)", category: "siem", user: "m.reyes", mitreTactic: "Initial Access", minutesAgo: 148 },
      { title: "New inbox rule forwards all mail containing 'invoice' or 'payroll' to an external address", severity: "high", sourceName: "Mail Audit (SIEM)", category: "siem", user: "m.reyes", mitreTactic: "Collection", minutesAgo: 140 },
      { title: "Internal phishing: 112 emails sent from m.reyes to staff in other departments", severity: "high", sourceName: "Email Gateway (SIEM)", category: "siem", user: "m.reyes", mitreTactic: "Lateral Movement", minutesAgo: 95 },
      { title: "DMARC aggregate report: unauthenticated mail claiming to be from agency.gov.ph", severity: "info", sourceName: "Email Gateway (SIEM)", category: "siem", mitreTactic: "Initial Access", minutesAgo: 300 },
      { title: "Scheduled password-expiry notice sent by IT to 210 users", severity: "low", sourceName: "Email Gateway (SIEM)", category: "siem", minutesAgo: 420 },
    ],
    risks: [
      { title: "Push-notification MFA vulnerable to fatigue attacks", asset: "Identity Provider", category: "Access Control", likelihood: 4, impact: 4, owner: "Identity Team", treatment: "Enable number matching now; move privileged and finance users to phishing-resistant MFA (FIDO2)" },
      { title: "Staff cannot reliably recognise phishing", asset: "Workforce", category: "Human Factor", likelihood: 4, impact: 3, owner: "Security Awareness", treatment: "Monthly phishing simulations with just-in-time training" },
      { title: "Mail can be auto-forwarded to external addresses", asset: "Email Platform", category: "Data Protection", likelihood: 3, impact: 4, owner: "Messaging Team", treatment: "Block external auto-forwarding by policy; alert on new forwarding rules" },
      { title: "DMARC policy set to none (spoofing not blocked)", asset: "Email Domain", category: "Configuration", likelihood: 3, impact: 3, owner: "Messaging Team", treatment: "Move DMARC from p=none to quarantine, then reject" },
    ],
    exerciseId: "ex-phishing",
  },
  {
    id: "ransomware-nightlock",
    title: "Ransomware Outbreak: \"NightLock\"",
    difficulty: "Intermediate",
    summary: "A macro-laden attachment leads to a C2 beacon, credential theft, lateral movement over RDP and encryption of a file server.",
    briefing:
      "02:40 — The night-shift analyst sees a burst of critical EDR alerts on FS-01, the main file server. Users arriving early report that shared folders are full of files ending in .nightlock " +
      "and a note demanding payment. The alerts go back several hours to a finance workstation. Reconstruct the attack chain, separate real alerts from noise, and decide on containment.",
    objectives: [
      "Order alerts into an attack chain mapped to MITRE ATT&CK tactics",
      "Tell true positives from benign or expected activity",
      "Choose containment that stops the spread but preserves evidence",
      "Rate the risks that let a single email become an outbreak",
    ],
    alerts: [
      { title: "Email with macro-enabled attachment 'Q3_Budget_Revision.xlsm' delivered", severity: "medium", sourceName: "Email Gateway (SIEM)", category: "siem", user: "j.delacruz", mitreTactic: "Initial Access", minutesAgo: 400 },
      { title: "EXCEL.EXE spawned powershell.exe with an encoded command", severity: "high", sourceName: "EDR", category: "edr", host: "WS-FIN-014", user: "j.delacruz", mitreTactic: "Execution", minutesAgo: 390 },
      { title: "Beaconing every 60 s to 203.0.113.77 over HTTPS (C2 profile match)", severity: "critical", sourceName: "Firewall (SIEM)", category: "siem", host: "WS-FIN-014", mitreTactic: "Command and Control", minutesAgo: 380 },
      { title: "rundll32.exe read LSASS process memory", severity: "critical", sourceName: "EDR", category: "edr", host: "WS-FIN-014", mitreTactic: "Credential Access", minutesAgo: 330 },
      { title: "RDP logon to FS-01 as svc_backup from WS-FIN-014", severity: "high", sourceName: "Windows Security (SIEM)", category: "siem", host: "FS-01", user: "svc_backup", mitreTactic: "Lateral Movement", minutesAgo: 240 },
      { title: "vssadmin.exe delete shadows /all /quiet", severity: "critical", sourceName: "EDR", category: "edr", host: "FS-01", user: "svc_backup", mitreTactic: "Impact", minutesAgo: 35 },
      { title: "Mass file modification: 48,000 files renamed to *.nightlock in 6 minutes", severity: "critical", sourceName: "EDR", category: "edr", host: "FS-01", mitreTactic: "Impact", minutesAgo: 28 },
      { title: "Port scan of 10.10.0.0/16 from SCAN-01 (authorised weekly vulnerability scan window)", severity: "low", sourceName: "Firewall (SIEM)", category: "siem", host: "SCAN-01", mitreTactic: "Discovery", minutesAgo: 600 },
      { title: "Antivirus signature update failed on WS-LAB-03", severity: "low", sourceName: "EDR", category: "edr", host: "WS-LAB-03", minutesAgo: 520 },
    ],
    risks: [
      { title: "File servers have no offline or immutable backups", asset: "File Servers", category: "Business Continuity", likelihood: 4, impact: 5, owner: "Infrastructure", treatment: "Immutable/offline backups with tested restores; separate backup credentials" },
      { title: "Office macros from the internet are allowed to run", asset: "Workstations", category: "Configuration", likelihood: 4, impact: 4, owner: "Desktop Engineering", treatment: "Block macros in files from the internet via policy" },
      { title: "Flat network: workstations can RDP to servers", asset: "Internal Network", category: "Access Control", likelihood: 3, impact: 5, owner: "Network Team", treatment: "Segment network; allow RDP only from hardened jump hosts" },
      { title: "Service account with domain-wide admin rights and a static password", asset: "Active Directory", category: "Access Control", likelihood: 3, impact: 5, owner: "Identity Team", treatment: "Least privilege; managed service accounts; rotate credentials" },
    ],
    engagement: {
      name: "NightLock Post-Incident Internal Assessment",
      client: "Training Agency",
      type: "network",
      scope: ["10.10.0.0/16 (internal)", "Active Directory domain corp.training.local"],
      status: "reporting",
      lead: "Instructor",
      summary: "",
      findings: [
        { title: "LSASS not protected (Credential Guard / RunAsPPL disabled)", cvssVector: "CVSS:3.1/AV:L/AC:L/PR:H/UI:N/S:C/C:H/I:H/A:H", cwe: "CWE-522", affected: "All Windows workstations", description: "Credential material in LSASS memory can be read by any process running with administrative rights, enabling theft of domain credentials.", evidence: "Registry: HKLM\\SYSTEM\\CurrentControlSet\\Control\\Lsa RunAsPPL not set on 214 of 220 sampled hosts.", recommendation: "Enable LSA protection (RunAsPPL) and Credential Guard through Group Policy." },
        { title: "SMB signing not required on servers", cvssVector: "CVSS:3.1/AV:A/AC:H/PR:N/UI:N/S:U/C:H/I:H/A:N", cwe: "CWE-294", affected: "FS-01, FS-02, APP-03", description: "Without required SMB signing, an attacker on the internal network can relay captured authentication to servers.", evidence: "nmap smb2-security-mode: 'Message signing enabled but not required' on 3 servers.", recommendation: "Require SMB signing on all servers and domain controllers." },
        { title: "RDP reachable from all workstations to servers", cvssVector: "CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:H", cwe: "CWE-284", affected: "10.10.20.0/24 (server VLAN)", description: "Any workstation can open RDP sessions to servers, allowing stolen credentials to be used for lateral movement.", evidence: "TCP/3389 open from WS-FIN-014 to 41 servers.", recommendation: "Restrict RDP to a jump host with MFA; block workstation-to-server RDP at the firewall." },
        { title: "Shared local administrator password across workstations", cvssVector: "CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:H", cwe: "CWE-521", affected: "All workstations", description: "The same local administrator password is used on every workstation, so compromising one machine gives administrative access to all of them.", evidence: "NTLM hash of local 'Administrator' identical on 20 of 20 sampled hosts.", recommendation: "Deploy Windows LAPS to give each machine a unique, rotated local admin password." },
      ],
    },
    exerciseId: "ex-ransomware",
  },
  {
    id: "web-portal-breach",
    title: "Web Application Breach: Citizen Portal",
    difficulty: "Advanced",
    summary: "SQL injection on a public portal leads to data exfiltration and a web shell. An emergency penetration test then confirms the weaknesses.",
    briefing:
      "Mid-morning — the WAF reports a spike of SQL injection attempts against the Citizen Portal, followed by unusually large responses from the search API. " +
      "That night, the database server sends 2.3 GB to an unknown IP and the EDR finds a new script in the portal's upload folder. An emergency penetration test has been commissioned. " +
      "Your task: triage the alerts, then score the pentest findings correctly with CVSS v3.1.",
    objectives: [
      "Connect web-attack alerts to exfiltration and persistence",
      "Score web vulnerabilities with CVSS v3.1, metric by metric",
      "Choose root-cause fixes rather than symptom fixes",
    ],
    alerts: [
      { title: "WAF: 1,240 SQL injection signatures from 198.51.100.23 against /api/search", severity: "medium", sourceName: "WAF (SIEM)", category: "siem", host: "WEB-01", mitreTactic: "Initial Access", minutesAgo: 600 },
      { title: "Response-size anomaly: /api/search returned 180x the normal payload", severity: "high", sourceName: "WAF (SIEM)", category: "siem", host: "WEB-01", mitreTactic: "Collection", minutesAgo: 590 },
      { title: "Outbound transfer of 2.3 GB from DB-01 to 198.51.100.23", severity: "critical", sourceName: "Firewall (SIEM)", category: "siem", host: "DB-01", mitreTactic: "Exfiltration", minutesAgo: 120 },
      { title: "New script file created in /var/www/portal/uploads/ (web shell signature)", severity: "critical", sourceName: "EDR", category: "edr", host: "WEB-01", mitreTactic: "Persistence", minutesAgo: 110 },
      { title: "www-data spawned /bin/sh executing 'id; uname -a'", severity: "critical", sourceName: "EDR", category: "edr", host: "WEB-01", user: "www-data", mitreTactic: "Execution", minutesAgo: 105 },
      { title: "Portal admin login from a Tor exit node", severity: "high", sourceName: "Application Log (SIEM)", category: "siem", host: "WEB-01", user: "portal_admin", mitreTactic: "Initial Access", minutesAgo: 80 },
      { title: "TLS certificate for portal expires in 25 days", severity: "info", sourceName: "Certificate Monitor (SIEM)", category: "siem", host: "WEB-01", minutesAgo: 900 },
    ],
    risks: [
      { title: "Citizen data exposed through injectable public API", asset: "Citizen Portal", category: "Vulnerability Management", likelihood: 5, impact: 5, owner: "Web Team", treatment: "Fix SQL injection; secure code review of all endpoints" },
      { title: "Database server can make outbound internet connections", asset: "DB-01", category: "Access Control", likelihood: 3, impact: 5, owner: "Network Team", treatment: "Deny-all egress from database tier" },
      { title: "No secure development lifecycle for public applications", asset: "Development", category: "Compliance", likelihood: 4, impact: 4, owner: "CIO", treatment: "Adopt OWASP SAMM; SAST/DAST in CI; pentest before release" },
    ],
    engagement: {
      name: "Citizen Portal Emergency Penetration Test",
      client: "Training Agency",
      type: "web_app",
      scope: ["https://portal.training.example", "https://portal.training.example/api/*"],
      status: "in_progress",
      lead: "Instructor",
      summary: "",
      findings: [
        { title: "SQL injection in search API", cvssVector: "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H", cwe: "CWE-89", affected: "GET /api/search?q=", description: "User input is concatenated into SQL. An unauthenticated attacker can read and modify the entire database.", evidence: "q=x' UNION SELECT username,password_hash FROM admins-- returned admin hashes.", recommendation: "Use parameterised queries everywhere; least-privilege DB account; WAF as defence in depth only." },
        { title: "Unrestricted file upload allows code execution", cvssVector: "CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:H", cwe: "CWE-434", affected: "POST /profile/upload", description: "Any registered user can upload a server-side script that the web server then executes.", evidence: "Uploaded test.php containing phpinfo(); executed at /uploads/test.php.", recommendation: "Allow-list file types by content; store uploads outside the web root; disable script execution in upload directories." },
        { title: "Stored cross-site scripting in feedback", cvssVector: "CVSS:3.1/AV:N/AC:L/PR:L/UI:R/S:C/C:L/I:L/A:N", cwe: "CWE-79", affected: "/feedback (rendered in admin console)", description: "Feedback from logged-in users is shown to administrators without encoding, so scripts run in the admin's browser.", evidence: "<img src=x onerror=alert(document.cookie)> fired when an admin opened the message.", recommendation: "Context-aware output encoding; Content-Security-Policy; HttpOnly session cookies." },
        { title: "No rate limiting on login", cvssVector: "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:N/A:N", cwe: "CWE-307", affected: "POST /login", description: "Unlimited login attempts allow password guessing against citizen and admin accounts.", evidence: "5,000 attempts in 3 minutes with no lockout or delay.", recommendation: "Rate limit per account and IP; add MFA for administrators." },
      ],
    },
    exerciseId: "ex-web",
  },
];

// =====================================================================
// Exercises
// =====================================================================
export const EXERCISES: Exercise[] = [
  {
    id: "ex-phishing",
    scenarioId: "phishing-payroll",
    title: "Spot the Phish and Contain the Account",
    description: "Six questions on recognising the phishing email, following the account takeover and responding to it.",
    minutes: 10,
    questions: [
      {
        id: "q1", type: "choice", points: 10,
        prompt: "Which detail is the strongest sign that the payroll email is phishing?",
        context: "From: Payroll Office <hr@agency-gov-ph.payroll-update.com>\nSubject: Urgent: Payroll Update Required\n\"Re-enter your login before 5 PM today or your salary will be delayed.\"",
        options: ["It mentions payroll", "The sender domain only imitates agency.gov.ph and the message creates urgency", "It was sent on a Monday", "It contains the agency logo"],
        answer: 1,
        explanation: "Look-alike domains (here agency-gov-ph.payroll-update.com, which is really payroll-update.com) and artificial deadlines are classic phishing signs. Logos and topics are easily copied.",
      },
      {
        id: "q2", type: "choice", points: 10,
        prompt: "The account approved one MFA push after denying 14. What is this technique, and which control stops it best?",
        options: ["Brute force; longer passwords", "MFA fatigue (push bombing); number matching or phishing-resistant MFA such as FIDO2 keys", "Session hijacking; shorter session timeouts", "SIM swapping; SMS codes"],
        answer: 1,
        explanation: "MFA fatigue (MITRE T1621) floods the user with prompts until one is approved. Number matching forces the user to type a code shown on the login screen; FIDO2 keys cannot be phished at all.",
      },
      {
        id: "q3", type: "choice", points: 10,
        prompt: "An inbox rule now forwards mail containing 'invoice' or 'payroll' to an external address. Which MITRE ATT&CK tactic is this?",
        options: ["Persistence", "Collection (Email Forwarding Rule, T1114.003)", "Discovery", "Impact"],
        answer: 1,
        explanation: "Forwarding rules collect data quietly and keep working even after a password reset, which is why they must be removed during response.",
      },
      {
        id: "q4", type: "choice", points: 15,
        prompt: "What is the right first response for the compromised account m.reyes?",
        options: [
          "Reset the password only",
          "Disable the account or reset the password, revoke all sessions and tokens, remove the forwarding rule, then review sign-ins and sent mail",
          "Delete the user's mailbox",
          "Wait for more alerts to confirm",
        ],
        answer: 1,
        explanation: "A password reset alone leaves active sessions, refresh tokens and malicious rules in place. Contain fully, then scope: who else got the internal phishing emails, and what was forwarded?",
      },
      {
        id: "q5", type: "choice", points: 10,
        prompt: "The 'password-expiry notice sent by IT to 210 users' alert is best classified as:",
        options: ["True positive: escalate", "Benign / expected activity: close, and consider tuning the rule", "Part of the phishing campaign", "Critical: isolate the mail server"],
        answer: 1,
        explanation: "It is scheduled, legitimate IT activity. Recognising noise is as important as spotting attacks; tune the rule so analysts are not distracted.",
      },
      {
        id: "q6", type: "rating", points: 15,
        prompt: "Rate this risk on the 5×5 matrix: \"Push-notification MFA vulnerable to fatigue attacks.\"",
        context: "Likelihood: 1 Rare … 5 Almost certain. Impact: 1 Insignificant … 5 Severe. MFA fatigue is widely used by criminal groups, and an approved push gives full access to the user's mailbox and cloud apps.",
        answer: { likelihood: 4, impact: 4 },
        explanation: "Likely (4): the technique is common and cheap, and it just worked here. Major impact (4): full account takeover, internal phishing and data collection, though not by itself a full network compromise.",
      },
    ],
  },
  {
    id: "ex-ransomware",
    scenarioId: "ransomware-nightlock",
    title: "NightLock Triage Drill",
    description: "Rebuild the attack chain, separate real alerts from noise and choose containment.",
    minutes: 15,
    questions: [
      {
        id: "q1", type: "choice", points: 10,
        prompt: "Which alert is the earliest step of this attack?",
        options: ["Mass file rename on FS-01", "Email with macro-enabled attachment 'Q3_Budget_Revision.xlsm'", "vssadmin delete shadows", "Port scan from SCAN-01"],
        answer: 1,
        explanation: "Initial access came through the macro-enabled spreadsheet. The scan from SCAN-01 is earlier in time but is the authorised vulnerability scanner, not part of the attack.",
      },
      {
        id: "q2", type: "choice", points: 10,
        prompt: "EXCEL.EXE spawned powershell.exe with an encoded command. Which tactic does this represent?",
        options: ["Execution", "Exfiltration", "Reconnaissance", "Impact"],
        answer: 0,
        explanation: "Execution (T1059.001 PowerShell, launched from a malicious macro, T1204.002). Office applications should almost never start PowerShell.",
      },
      {
        id: "q3", type: "choice", points: 10,
        prompt: "\"rundll32.exe read LSASS process memory\" on WS-FIN-014 means the attacker was most likely:",
        options: ["Encrypting files", "Stealing credentials (Credential Access, T1003.001)", "Scanning the network", "Installing updates"],
        answer: 1,
        explanation: "Dumping LSASS yields password hashes and tickets. That is how the attacker obtained svc_backup and moved to FS-01 over RDP.",
      },
      {
        id: "q4", type: "choice", points: 15,
        prompt: "\"vssadmin.exe delete shadows /all /quiet\" on FS-01 should be classified as:",
        options: ["False positive: routine maintenance", "True positive: escalate immediately, ransomware is destroying recovery points", "Low priority: review next week", "Informational"],
        answer: 1,
        explanation: "Inhibit System Recovery (T1490) happens just before encryption in most ransomware attacks. It is one of the highest-confidence ransomware indicators.",
      },
      {
        id: "q5", type: "choice", points: 15,
        prompt: "What should the first containment step be for WS-FIN-014 and FS-01?",
        options: [
          "Power both machines off immediately",
          "Network-isolate both hosts with EDR containment, preserving memory and disk for forensics, and disable svc_backup",
          "Pay the ransom to get the files back quickly",
          "Delete the encrypted files and restore from shadow copies",
        ],
        answer: 1,
        explanation: "Isolation stops spread and C2 while keeping volatile evidence such as memory, which a shutdown destroys. The stolen service account must be disabled, or the attacker simply moves on. Shadow copies were already deleted.",
      },
      {
        id: "q6", type: "rating", points: 15,
        prompt: "Rate the risk: \"File servers have no offline or immutable backups.\"",
        context: "Ransomware deliberately targets backups it can reach. Without an offline copy, encrypted data may be unrecoverable.",
        answer: { likelihood: 4, impact: 5 },
        explanation: "Likely (4): ransomware is the most common destructive attack on public agencies and actively hunts backups. Severe (5): permanent loss of records and long outages.",
      },
    ],
  },
  {
    id: "ex-web",
    scenarioId: "web-portal-breach",
    title: "Score the Citizen Portal Findings (CVSS v3.1)",
    description: "Use the CVSS calculator to score three web vulnerabilities, then pick the right fixes.",
    minutes: 20,
    questions: [
      {
        id: "q1", type: "cvss", points: 20,
        prompt: "Score: SQL injection in the public search API.",
        context: "Anyone on the internet can exploit it without logging in or any user interaction. It allows reading and modifying the entire database, and the attacker could also delete data.",
        answer: "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
        explanation: "AV:N (internet), AC:L, PR:N (no login), UI:N, S:U (impact stays in the application's own database), C/I/A:H. Score 9.8 Critical.",
      },
      {
        id: "q2", type: "cvss", points: 20,
        prompt: "Score: Unrestricted file upload that leads to code execution.",
        context: "Any registered (low-privilege) citizen account can upload a script that runs on the web server as the web server user.",
        answer: "CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:H",
        explanation: "Same as SQL injection except Privileges Required is Low, because an ordinary account is needed. Score 8.8 High.",
      },
      {
        id: "q3", type: "cvss", points: 20,
        prompt: "Score: Stored cross-site scripting in the feedback form.",
        context: "A logged-in user submits feedback containing script. It runs in an administrator's browser when they open the message, letting the attacker read or change limited data in the admin's session.",
        answer: "CVSS:3.1/AV:N/AC:L/PR:L/UI:R/S:C/C:L/I:L/A:N",
        explanation: "UI:R because an admin must open the message. S:C because the vulnerable component (the server) impacts another (the admin's browser). C:L/I:L, A:N. Score 5.4 Medium.",
      },
      {
        id: "q4", type: "choice", points: 10,
        prompt: "What is the root-cause fix for the SQL injection?",
        options: ["Add a WAF rule for UNION SELECT", "Use parameterised queries (prepared statements) for every database call", "Hide error messages", "Change the database password"],
        answer: 1,
        explanation: "Parameterised queries remove the vulnerability. WAF rules and hidden errors only make exploitation harder and are routinely bypassed.",
      },
      {
        id: "q5", type: "choice", points: 10,
        prompt: "A web shell was found in /uploads/. What should happen first?",
        options: [
          "Delete the file and carry on",
          "Take WEB-01 out of service (or isolate it), preserve a disk image and logs, then hunt for other web shells and rebuild from a known-good source",
          "Rename the uploads folder",
          "Block the attacker's single IP address",
        ],
        answer: 1,
        explanation: "Attackers usually leave more than one foothold. Preserve evidence, assume compromise of the server, and rebuild rather than clean. A single IP block is trivially bypassed.",
      },
    ],
  },
];

export const scenarioById = (id: string) => SCENARIOS.find((s) => s.id === id);
export const exerciseById = (id: string) => EXERCISES.find((e) => e.id === id);
