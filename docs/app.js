const I18N = {
  el: {
    title: "ARTEX Security Lab — Προσομοιωτής Εισβολής & Άμυνας",
    subtitle: "Purple Team / MITRE ATT&CK Educational Simulator & Automated AppSec Lab",
    exportBtn: "Εξαγωγή Report (.md)",
    kpiRisk: "Δείκτης Κινδύνου",
    kpiStatus: "Κατάσταση Προσομοίωσης",
    kpiDefenses: "Ενεργές Άμυνες",
    kpiAlerts: "SIEM / IDS Alerts",
    statusReady: "Έτοιμο",
    statusRunning: "Σε εξέλιξη...",
    statusBlocked: "ΑΠΕΤΡΑΠΗ",
    statusCompromised: "ΠΑΡΑΒΙΑΣΗ",
    scenarioHeading: "1. Σενάριο Εισβολής (MITRE ATT&CK)",
    defensesHeading: "2. Αμυντικοί Μηχανισμοί (Blue Team)",
    defensesHint: "Ενεργοποίησε ή απενεργοποίησε άμυνες και τρέξε ξανά την προσομοίωση για να δεις πού μπλοκάρεται η επίθεση.",
    runBtn: "▶ Εκτέλεση Προσομοίωσης",
    resetBtn: "↺ Επαναφορά",
    graphHeading: "Asset & Kill-Chain Exploration Graph",
    legIdle: "Αδρανές",
    legProbe: "Δοκιμή",
    legComp: "Παραβίαση",
    legBlocked: "Μπλοκαρίστηκε",
    stagePlaceholder: "Επίλεξε ένα σενάριο και πάτησε «Εκτέλεση Προσομοίωσης» για να δεις βήμα-βήμα την εξέλιξη και τα αμυντικά μέτρα.",
    siemHeading: "Live SIEM / IDS Telemetry & Detection Rules",
    logEmpty: "Αναμονή εκκίνησης προσομοίωσης...",
    remediationHeading: "Προτάσεις Θωράκισης (Blue Team Remediation)",
    footerNote: "Εκπαιδευτικό & αμυντικό περιβάλλον προσομοίωσης (Breach & Attack Simulation). Δεν εκτελεί πραγματικές επιθέσεις. Powered by ARTEX Security Lab."
  },
  en: {
    title: "ARTEX Security Lab — Intrusion & Defense Simulator",
    subtitle: "Purple Team / MITRE ATT&CK Educational Simulator & Automated AppSec Lab",
    exportBtn: "Export Report (.md)",
    kpiRisk: "Risk Score",
    kpiStatus: "Simulation Status",
    kpiDefenses: "Active Defenses",
    kpiAlerts: "SIEM / IDS Alerts",
    statusReady: "Ready",
    statusRunning: "Running...",
    statusBlocked: "BLOCKED",
    statusCompromised: "COMPROMISED",
    scenarioHeading: "1. Intrusion Scenario (MITRE ATT&CK)",
    defensesHeading: "2. Defensive Controls (Blue Team)",
    defensesHint: "Toggle defensive controls ON/OFF and re-run the simulation to observe where the attack chain is stopped.",
    runBtn: "▶ Run Simulation",
    resetBtn: "↺ Reset",
    graphHeading: "Asset & Kill-Chain Exploration Graph",
    legIdle: "Idle",
    legProbe: "Probing",
    legComp: "Compromised",
    legBlocked: "Blocked",
    stagePlaceholder: "Select a scenario and click 'Run Simulation' to observe kill-chain progression and defensive detections.",
    siemHeading: "Live SIEM / IDS Telemetry & Detection Rules",
    logEmpty: "Waiting for simulation run...",
    remediationHeading: "Blue Team Remediation Recommendations",
    footerNote: "Educational & defensive Breach & Attack Simulation (BAS) lab. No live attacks are executed. Powered by ARTEX Security Lab."
  }
};

const SCENARIOS = [
  {
    id: "sqli-chain",
    title: { el: "Web App SQLi → Auth Bypass → DB Access", en: "Web App SQLi → Auth Bypass → DB Access" },
    mitre: ["T1190", "T1078", "T1005"],
    defenses: [
      { id: "waf", label: { el: "Web Application Firewall (WAF)", en: "Web Application Firewall (WAF)" }, desc: { el: "Φιλτράρει ύποπτα SQL patterns στην είσοδο", en: "Filters anomalous SQL patterns at the edge" } },
      { id: "param", label: { el: "Parameterized Queries / ORM", en: "Parameterized Queries / ORM" }, desc: { el: "Εξαλείφει SQL injection στον κώδικα", en: "Eliminates SQL injection at the query layer" } },
      { id: "leastpriv", label: { el: "Least-Privilege DB Account", en: "Least-Privilege DB Account" }, desc: { el: "Περιορίζει πρόσβαση σε ευαίσθητους πίνακες", en: "Restricts access to sensitive database tables" } }
    ],
    stages: [
      {
        node: "Edge / WAF",
        mitre: "T1595",
        blockedBy: "waf",
        action: { el: "Ανίχνευση login endpoint & αποστολή μη-έγκυρων παραμέτρων (simulated).", en: "Endpoint discovery & malformed parameter probe (simulated)." },
        blockedMsg: { el: "Το WAF εντόπισε ανώμαλο pattern στο HTTP αίτημα και απέρριψε τη σύνδεση (HTTP 403).", en: "WAF detected anomalous HTTP parameter pattern and dropped the request (HTTP 403)." },
        alert: { severity: "medium", rule: "WAF-SQLI-ANOMALY", msg: "Anomalous input signature detected on /api/login" }
      },
      {
        node: "Web App / API",
        mitre: "T1190",
        blockedBy: "param",
        action: { el: "Προσπάθεια παράκαμψης ελέγχου ταυτότητας λόγω μη-παραμετροποιημένου query.", en: "Attempted authentication bypass via unparameterized query." },
        blockedMsg: { el: "Τα Parameterized Queries αντιμετώπισαν την είσοδο ως απλό κείμενο — η παράκαμψη απέτυχε.", en: "Parameterized queries bound input strictly as data — auth bypass failed." },
        alert: { severity: "high", rule: "APP-AUTH-ANOMALY", msg: "Suspicious login query behavior flagged by RASP/App Telemetry" }
      },
      {
        node: "Auth Session",
        mitre: "T1078",
        blockedBy: null,
        action: { el: "Έκδοση έγκυρου session token με αυξημένα δικαιώματα (simulated).", en: "Elevated session token issued (simulated)." },
        blockedMsg: { el: "", en: "" },
        alert: { severity: "high", rule: "IAM-UNUSUAL-ADMIN", msg: "Admin session created without matching MFA challenge" }
      },
      {
        node: "PostgreSQL DB",
        mitre: "T1005",
        blockedBy: "leastpriv",
        action: { el: "Προσπάθεια ανάγνωσης πίνακα ευαίσθητων εγγραφών.", en: "Attempted bulk read on sensitive records table." },
        blockedMsg: { el: "Ο λογαριασμός DB έχει Least-Privilege δικαιώματα — η πρόσβαση στον πίνακα απορρίφθηκε.", en: "Least-privilege DB role denied read access to restricted schema." },
        alert: { severity: "high", rule: "DB-BULK-SELECT", msg: "Unusual bulk SELECT volume detected on production database" }
      }
    ],
    remediations: {
      el: [
        "Χρήση Parameterized Queries / Prepared Statements σε όλα τα database calls.",
        "Ενεργοποίηση WAF με κανόνες OWASP Core Rule Set (CRS) και rate limiting.",
        "Εφαρμογή Least-Privilege roles στη βάση δεδομένων & ενεργοποίηση DB audit logs."
      ],
      en: [
        "Use Parameterized Queries / Prepared Statements across all data access layers.",
        "Deploy WAF with OWASP Core Rule Set (CRS) and login rate limiting.",
        "Enforce Least-Privilege database roles and enable query audit logging."
      ]
    }
  },
  {
    id: "phish-lateral",
    title: { el: "Phishing → Credential Stuffing → Lateral Movement", en: "Phishing → Credential Stuffing → Lateral Movement" },
    mitre: ["T1566", "T1110.004", "T1021"],
    defenses: [
      { id: "ratelimit", label: { el: "Rate Limiting & Bot Protection", en: "Rate Limiting & Bot Protection" }, desc: { el: "Μπλοκάρει αυτοματοποιημένες δοκιμές login", en: "Blocks automated login attempts" } },
      { id: "mfa", label: { el: "Phishing-Resistant MFA (FIDO2)", en: "Phishing-Resistant MFA (FIDO2)" }, desc: { el: "Αποτρέπει είσοδο μόνο με κωδικό", en: "Prevents password-only account takeover" } },
      { id: "seg", label: { el: "Network Segmentation (Zero Trust)", en: "Network Segmentation (Zero Trust)" }, desc: { el: "Απομονώνει τα εσωτερικά subnets", en: "Isolates internal subnets and admin hosts" } }
    ],
    stages: [
      {
        node: "Identity Portal",
        mitre: "T1110.004",
        blockedBy: "ratelimit",
        action: { el: "Αυτοματοποιημένες δοκιμές διαρρεύσαντων credentials (simulated).", en: "Automated replay of leaked credential pairs (simulated)." },
        blockedMsg: { el: "Το Rate Limiting κλείδωσε την IP/συνεδρία μετά από 5 αποτυχημένες προσπάθειες.", en: "Rate limiting throttled and blocked the source after 5 failed attempts." },
        alert: { severity: "medium", rule: "AUTH-CRED-STUFFING", msg: "High-velocity failed logins from single ASN" }
      },
      {
        node: "SSO / MFA Gate",
        mitre: "T1078",
        blockedBy: "mfa",
        action: { el: "Επιτυχής εισαγωγή κωδικού και προσπάθεια σύνδεσης στον λογαριασμό.", en: "Valid password accepted; attempting full session sign-in." },
        blockedMsg: { el: "Το FIDO2 Hardware MFA απέρριψε τη σύνδεση χωρίς φυσικό security key.", en: "FIDO2 MFA blocked sign-in lacking cryptographic hardware assertion." },
        alert: { severity: "high", rule: "SSO-MFA-DENIED", msg: "Login attempt from new device rejected by MFA policy" }
      },
      {
        node: "Internal VPN",
        mitre: "T1133",
        blockedBy: null,
        action: { el: "Πρόσβαση στο εταιρικό εσωτερικό δίκτυο μέσω εξωτερικής υπηρεσίας.", en: "Access gained to internal network via remote gateway." },
        blockedMsg: { el: "", en: "" },
        alert: { severity: "medium", rule: "VPN-GEO-ANOMALY", msg: "Impossible-travel VPN login detected" }
      },
      {
        node: "Staging Server",
        mitre: "T1021",
        blockedBy: "seg",
        action: { el: "Προσπάθεια πλευρικής μετακίνησης (Lateral Movement) προς staging hosts.", en: "Attempted lateral movement toward internal staging hosts." },
        blockedMsg: { el: "Το Network Segmentation / firewall policy απαγόρευσε τη σύνδεση μεταξύ subnets.", en: "Zero-Trust network segmentation denied cross-subnet administrative traffic." },
        alert: { severity: "high", rule: "NET-LATERAL-SCAN", msg: "Internal east-west port sweep blocked by micro-segmentation" }
      }
    ],
    remediations: {
      el: [
        "Υποχρεωτικό Phishing-Resistant MFA (Passkeys / FIDO2) σε όλους τους λογαριασμούς.",
        "Adaptive Rate Limiting και lockout policies στο Identity Provider.",
        "Micro-segmentation μεταξύ user workstations και production/staging servers."
      ],
      en: [
        "Enforce Phishing-Resistant MFA (Passkeys / FIDO2) across all accounts.",
        "Enable adaptive rate limiting and credential-stuffing protection on IdP.",
        "Implement micro-segmentation between user networks and staging/prod servers."
      ]
    }
  },
  {
    id: "ssrf-cloud",
    title: { el: "SSRF → Cloud Metadata → IAM Escalation", en: "SSRF → Cloud Metadata → IAM Escalation" },
    mitre: ["T1190", "T1552.005", "T1098"],
    defenses: [
      { id: "allowlist", label: { el: "URL Allowlist & IP Pinning", en: "URL Allowlist & IP Pinning" }, desc: { el: "Μπλοκάρει requests προς private/link-local IPs", en: "Blocks outbound requests to private/link-local IPs" } },
      { id: "imdsv2", label: { el: "Cloud IMDSv2 Enforcement", en: "Cloud IMDSv2 Enforcement" }, desc: { el: "Απαιτεί session token για metadata", en: "Requires session-oriented token for metadata access" } },
      { id: "iam", label: { el: "Scoped IAM Permissions", en: "Scoped IAM Permissions" }, desc: { el: "Απαγορεύει IAM privilege changes", en: "Denies IAM policy modification from compute roles" } }
    ],
    stages: [
      {
        node: "Webhook Fetcher",
        mitre: "T1190",
        blockedBy: "allowlist",
        action: { el: "Αποστολή εσωτερικής διεύθυνσης σε URL preview/webhook λειτουργία.", en: "Internal address supplied to server-side URL fetcher." },
        blockedMsg: { el: "Το Egress Allowlist / IP Pinning μπλόκαρε το request προς link-local/private range.", en: "Egress allowlist & IP pinning blocked request to link-local/RFC1918 range." },
        alert: { severity: "high", rule: "APP-SSRF-EGRESS", msg: "Outbound fetch attempted to restricted private IP range" }
      },
      {
        node: "Metadata Service",
        mitre: "T1552.005",
        blockedBy: "imdsv2",
        action: { el: "Προσπάθεια ανάγνωσης προσωρινών cloud credentials από metadata endpoint.", en: "Attempted retrieval of temporary instance credentials via metadata." },
        blockedMsg: { el: "Το IMDSv2 απαίτησε PUT session header και απέρριψε το απλό GET request.", en: "IMDSv2 rejected unauthenticated GET request lacking session token." },
        alert: { severity: "high", rule: "CLOUD-IMDS-ACCESS", msg: "Unexpected metadata endpoint query from web worker process" }
      },
      {
        node: "Cloud IAM",
        mitre: "T1098",
        blockedBy: "iam",
        action: { el: "Προσπάθεια κλιμάκωσης δικαιωμάτων IAM με το προσωρινό role.", en: "Attempted IAM role privilege escalation using instance token." },
        blockedMsg: { el: "Τα Scoped IAM Policies αρνήθηκαν κάθε ενέργεια iam:* από το compute role.", en: "Scoped IAM policy explicitly denied iam:* actions from app role." },
        alert: { severity: "high", rule: "IAM-PRIV-ESC", msg: "Denied IAM policy modification attempt from application role" }
      }
    ],
    remediations: {
      el: [
        "Επιβολή αυστηρού egress allowlist και DNS/IP pinning (όπως στα patches του BaaRai/ARTEX).",
        "Υποχρεωτική χρήση IMDSv2 σε cloud instances και απενεργοποίηση IMDSv1.",
        "Αυστηρά scoped IAM roles χωρίς δικαιώματα διαχείρισης ταυτοτήτων."
      ],
      en: [
        "Enforce strict egress allowlists and DNS/IP pinning (as hardened in BaaRai/ARTEX).",
        "Mandate IMDSv2 on cloud compute instances and disable IMDSv1.",
        "Apply least-privilege IAM roles with explicit deny on IAM mutations."
      ]
    }
  },
  {
    id: "api-bola",
    title: { el: "API BOLA / IDOR → Mass Data Harvesting", en: "API BOLA / IDOR → Mass Data Harvesting" },
    mitre: ["T1190", "T1530", "T1041"],
    defenses: [
      { id: "authz", label: { el: "Object-Level Authorization", en: "Object-Level Authorization" }, desc: { el: "Ελέγχει ιδιοκτησία πόρου σε κάθε API call", en: "Verifies resource ownership on every API call" } },
      { id: "uuid", label: { el: "Opaque UUIDs + API Gateway", en: "Opaque UUIDs + API Gateway" }, desc: { el: "Αποτρέπει sequential enumeration", en: "Prevents sequential ID enumeration & anomalies" } },
      { id: "dlp", label: { el: "API Rate & Anomaly Guard", en: "API Rate & Anomaly Guard" }, desc: { el: "Σταματά μαζική εξαγωγή δεδομένων", en: "Halts abnormal bulk data extraction" } }
    ],
    stages: [
      {
        node: "API Gateway",
        mitre: "T1595",
        blockedBy: "uuid",
        action: { el: "Δοκιμή διαδοχικών αναγνωριστικών (/api/v1/orders/1001..1050).", en: "Sequential identifier probing on /api/v1/orders/{id}." },
        blockedMsg: { el: "Το API Gateway + μη-προβλέψιμα UUIDs απέτρεψαν το enumeration.", en: "Opaque UUIDs and API gateway rules blocked sequential enumeration." },
        alert: { severity: "medium", rule: "API-ENUM-DETECTED", msg: "Sequential resource ID probing detected from authenticated client" }
      },
      {
        node: "Backend Service",
        mitre: "T1190",
        blockedBy: "authz",
        action: { el: "Αίτημα πρόσβασης σε εγγραφή που ανήκει σε άλλον χρήστη.", en: "Requesting record owned by another tenant/user." },
        blockedMsg: { el: "Ο έλεγχος Object-Level Authorization επέστρεψε HTTP 403 Forbidden.", en: "Object-Level Authorization check rejected cross-tenant access (HTTP 403)." },
        alert: { severity: "high", rule: "API-BOLA-VIOLATION", msg: "Cross-account object access attempt denied by AuthZ middleware" }
      },
      {
        node: "Data Export",
        mitre: "T1530",
        blockedBy: "dlp",
        action: { el: "Προσπάθεια μαζικής λήψης εγγραφών από το API.", en: "Attempted high-volume data harvesting via API responses." },
        blockedMsg: { el: "Το API Anomaly Guard διέκοψε το token λόγω ασυνήθιστου όγκου δεδομένων.", en: "API Anomaly Guard revoked session token upon abnormal egress volume." },
        alert: { severity: "high", rule: "DLP-API-BULK", msg: "Bulk data harvesting threshold exceeded — token revoked" }
      }
    ],
    remediations: {
      el: [
        "Έλεγχος Object-Level Authorization (BOLA) στον server για κάθε request.",
        "Χρήση τυχαίων UUIDs αντί για σειριακά integer IDs σε public APIs.",
        "Παρακολούθηση όγκου απαντήσεων & αυτόματο rate limiting στο API Gateway."
      ],
      en: [
        "Enforce server-side Object-Level Authorization (BOLA) on every endpoint.",
        "Use non-guessable UUIDs instead of sequential integer IDs in APIs.",
        "Monitor response volumes and apply anomaly-based throttling at the API Gateway."
      ]
    }
  }
];

let currentLang = "el";
let selectedScenario = SCENARIOS[0];
let activeDefenses = new Set();
let isRunning = false;
let lastRunReport = null;

const el = (id) => document.getElementById(id);

function applyI18n() {
  const dict = I18N[currentLang];
  document.documentElement.lang = currentLang;
  document.querySelectorAll("[data-i18n]").forEach((node) => {
    const key = node.getAttribute("data-i18n");
    if (dict[key]) node.textContent = dict[key];
  });
  renderScenarios();
  renderDefenses();
  renderRemediations();
  renderGraph([]);
}

function renderScenarios() {
  const container = el("scenarioList");
  container.innerHTML = "";
  SCENARIOS.forEach((sc) => {
    const btn = document.createElement("button");
    btn.className = "scenario-btn" + (sc.id === selectedScenario.id ? " selected" : "");
    btn.innerHTML = `<span class="sc-title">${sc.title[currentLang]}</span>
                     <span class="sc-meta">${sc.mitre.join(" · ")}</span>`;
    btn.onclick = () => {
      if (isRunning) return;
      selectedScenario = sc;
      activeDefenses.clear();
      resetSimulation();
      renderScenarios();
      renderDefenses();
      renderRemediations();
    };
    container.appendChild(btn);
  });

  const tags = el("mitreTags");
  tags.innerHTML = selectedScenario.mitre.map((m) => `<span class="tag">${m}</span>`).join("");
}

function renderDefenses() {
  const container = el("defenseList");
  container.innerHTML = "";
  selectedScenario.defenses.forEach((def) => {
    const div = document.createElement("div");
    div.className = "defense-item";
    const checked = activeDefenses.has(def.id) ? "checked" : "";
    div.innerHTML = `
      <label for="def-${def.id}">
        ${def.label[currentLang]}
        <small>${def.desc[currentLang]}</small>
      </label>
      <input type="checkbox" id="def-${def.id}" ${checked} />
    `;
    div.querySelector("input").onchange = (e) => {
      if (e.target.checked) activeDefenses.add(def.id);
      else activeDefenses.delete(def.id);
      updateDefenseKpi();
    };
    container.appendChild(div);
  });
  updateDefenseKpi();
}

function renderRemediations() {
  const list = el("remediationList");
  list.innerHTML = selectedScenario.remediations[currentLang]
    .map((item) => `<li>🛡️ ${item}</li>`)
    .join("");
}

function updateDefenseKpi() {
  const total = selectedScenario.defenses.length;
  const active = activeDefenses.size;
  const kpi = el("kpiDefenses");
  kpi.textContent = `${active} / ${total}`;
  kpi.className = "kpi-value " + (active === total ? "ok" : active > 0 ? "warn" : "danger");
}

function renderGraph(stageStates) {
  const svg = el("attackGraph");
  const stages = selectedScenario.stages;
  const width = 820;
  const spacing = width / (stages.length + 1);
  const cy = 115;

  const colors = {
    idle: "#334155",
    active: "#f59e0b",
    compromised: "#ef4444",
    blocked: "#22c55e"
  };

  let markup = "";

  // Edges
  for (let i = 0; i < stages.length - 1; i++) {
    const x1 = spacing * (i + 1) + 48;
    const x2 = spacing * (i + 2) - 48;
    const st = stageStates[i] || "idle";
    const stroke = st === "compromised" ? "#ef4444" : st === "blocked" ? "#22c55e" : "#334155";
    markup += `<line x1="${x1}" y1="${cy}" x2="${x2}" y2="${cy}" stroke="${stroke}" stroke-width="3" stroke-dasharray="${st === "idle" ? "6,6" : "0"}" />`;
  }

  // Nodes
  stages.forEach((stage, i) => {
    const cx = spacing * (i + 1);
    const st = stageStates[i] || "idle";
    const fill = colors[st];
    const badge = st === "blocked" ? "🛡️ BLOCKED" : st === "compromised" ? "⚠ BREACHED" : stage.mitre;
    markup += `
      <g>
        <rect x="${cx - 64}" y="${cy - 36}" width="128" height="72" rx="12" fill="#121a2a" stroke="${fill}" stroke-width="2.5" />
        <text x="${cx}" y="${cy - 6}" text-anchor="middle" fill="#f1f5f9" font-size="13" font-weight="700">${stage.node}</text>
        <text x="${cx}" y="${cy + 16}" text-anchor="middle" fill="${fill}" font-size="11" font-family="monospace">${badge}</text>
      </g>
    `;
  });

  svg.innerHTML = markup;
}

function appendLog(severity, rule, text) {
  const log = el("siemLog");
  if (log.querySelector(".log-empty")) log.innerHTML = "";
  const ts = new Date().toISOString().split("T")[1].slice(0, 8);
  const div = document.createElement("div");
  div.className = `log-entry ${severity}`;
  div.textContent = `[${ts} UTC] [${rule}] ${text}`;
  log.appendChild(div);
  log.scrollTop = log.scrollHeight;
}

function resetSimulation() {
  el("kpiRisk").textContent = "—";
  el("kpiRisk").className = "kpi-value neutral";
  el("kpiStatus").textContent = I18N[currentLang].statusReady;
  el("kpiStatus").className = "kpi-value neutral";
  el("kpiAlerts").textContent = "0";
  el("siemLog").innerHTML = `<div class="log-empty">${I18N[currentLang].logEmpty}</div>`;
  el("stageDetail").textContent = I18N[currentLang].stagePlaceholder;
  renderGraph([]);
  lastRunReport = null;
}

const sleep = (ms) => new Promise((r) => setTimeout(r, ms));

async function runSimulation() {
  if (isRunning) return;
  isRunning = true;
  el("runBtn").disabled = true;
  resetSimulation();

  el("kpiStatus").textContent = I18N[currentLang].statusRunning;
  el("kpiStatus").className = "kpi-value warn";

  const stages = selectedScenario.stages;
  const states = stages.map(() => "idle");
  let alerts = 0;
  let blockedAt = null;
  const logHistory = [];

  for (let i = 0; i < stages.length; i++) {
    const stage = stages[i];
    states[i] = "active";
    renderGraph(states);
    el("stageDetail").textContent = `[${stage.node} · ${stage.mitre}] ${stage.action[currentLang]}`;
    await sleep(750);

    alerts++;
    el("kpiAlerts").textContent = String(alerts);

    if (stage.blockedBy && activeDefenses.has(stage.blockedBy)) {
      states[i] = "blocked";
      renderGraph(states);
      el("stageDetail").textContent = `🛡️ ${stage.blockedMsg[currentLang]}`;
      appendLog("blocked", stage.alert.rule, `BLOCKED — ${stage.blockedMsg[currentLang]}`);
      logHistory.push({ stage: stage.node, mitre: stage.mitre, outcome: "BLOCKED", detail: stage.blockedMsg[currentLang] });
      blockedAt = stage.node;
      break;
    } else {
      states[i] = "compromised";
      renderGraph(states);
      appendLog(stage.alert.severity, stage.alert.rule, stage.alert.msg);
      logHistory.push({ stage: stage.node, mitre: stage.mitre, outcome: "COMPROMISED", detail: stage.action[currentLang] });
      await sleep(550);
    }
  }

  const compromisedCount = states.filter((s) => s === "compromised").length;
  const riskScore = blockedAt
    ? Math.max(10, Math.round((compromisedCount / stages.length) * 55))
    : 95;

  el("kpiRisk").textContent = `${riskScore} / 100`;
  el("kpiRisk").className = "kpi-value " + (riskScore <= 30 ? "ok" : riskScore <= 60 ? "warn" : "danger");

  if (blockedAt) {
    el("kpiStatus").textContent = I18N[currentLang].statusBlocked;
    el("kpiStatus").className = "kpi-value ok";
  } else {
    el("kpiStatus").textContent = I18N[currentLang].statusCompromised;
    el("kpiStatus").className = "kpi-value danger";
  }

  lastRunReport = {
    scenario: selectedScenario.title[currentLang],
    mitre: selectedScenario.mitre,
    activeDefenses: selectedScenario.defenses.filter((d) => activeDefenses.has(d.id)).map((d) => d.label[currentLang]),
    outcome: blockedAt ? `BLOCKED at ${blockedAt}` : "COMPROMISED",
    riskScore,
    alerts,
    logHistory,
    remediations: selectedScenario.remediations[currentLang]
  };

  isRunning = false;
  el("runBtn").disabled = false;
}

function exportReport() {
  if (!lastRunReport) {
    alert(currentLang === "el" ? "Τρέξε πρώτα μια προσομοίωση για να δημιουργηθεί αναφορά." : "Run a simulation first to generate a report.");
    return;
  }
  const r = lastRunReport;
  const md = [
    `# ARTEX Security Lab — Purple Team Simulation Report`,
    ``,
    `- **Scenario:** ${r.scenario}`,
    `- **MITRE ATT&CK:** ${r.mitre.join(", ")}`,
    `- **Outcome:** ${r.outcome}`,
    `- **Risk Score:** ${r.riskScore} / 100`,
    `- **SIEM Alerts:** ${r.alerts}`,
    `- **Active Defenses:** ${r.activeDefenses.length ? r.activeDefenses.join(", ") : "None"}`,
    ``,
    `## Stage Timeline`,
    ``,
    ...r.logHistory.map((h) => `- **${h.stage}** (\`${h.mitre}\`) — **${h.outcome}**: ${h.detail}`),
    ``,
    `## Blue Team Remediation`,
    ``,
    ...r.remediations.map((rem) => `- ${rem}`),
    ``
  ].join("\n");

  const blob = new Blob([md], { type: "text/markdown;charset=utf-8" });
  const a = document.createElement("a");
  a.href = URL.createObjectURL(blob);
  a.download = `artex-simulation-report-${Date.now()}.md`;
  a.click();
}

el("runBtn").onclick = runSimulation;
el("resetBtn").onclick = resetSimulation;
el("exportBtn").onclick = exportReport;
el("langToggle").onclick = () => {
  currentLang = currentLang === "el" ? "en" : "el";
  applyI18n();
};

applyI18n();
