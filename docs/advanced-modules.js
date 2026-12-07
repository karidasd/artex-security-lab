// =========================================================================
// ARTEX Security Lab — Advanced Modules:
//   1. MITRE ATT&CK Defensive Coverage Heatmap
//   2. Automated Security Score Trend Chart (docs/history.json)
//   3. SOC Analyst Log Investigation Challenge (5 Cases)
// =========================================================================

(function () {
  const $ = (id) => document.getElementById(id);

  // ---------- 1. MITRE ATT&CK COVERAGE HEATMAP ----------
  const CONTROLS = [
    { id: "waf", label: "WAF & Rate Limit" },
    { id: "mfa", label: "FIDO2 MFA & SSO" },
    { id: "appsec", label: "AuthZ & Param Queries" },
    { id: "egress", label: "IMDSv2 & Egress Pinning" },
    { id: "seg", label: "Zero-Trust Segmentation" },
    { id: "siem", label: "SIEM & DLP Monitoring" }
  ];

  const MATRIX = [
    {
      tactic: "Reconnaissance",
      techniques: [
        { id: "T1595", name: "Active Scanning", full: ["waf"], partial: ["siem"] },
        { id: "T1592", name: "Gather Host Info", full: ["waf", "appsec"], partial: ["siem"] },
        { id: "T1589", name: "Identity Recon", full: ["mfa"], partial: ["siem"] }
      ]
    },
    {
      tactic: "Initial Access",
      techniques: [
        { id: "T1190", name: "Exploit Public App", full: ["waf", "appsec"], partial: ["siem"] },
        { id: "T1566", name: "Phishing", full: ["mfa"], partial: ["siem"] },
        { id: "T1078", name: "Valid Accounts", full: ["mfa", "siem"], partial: ["waf"] }
      ]
    },
    {
      tactic: "Credential Access",
      techniques: [
        { id: "T1110.004", name: "Credential Stuffing", full: ["waf", "mfa"], partial: ["siem"] },
        { id: "T1552.005", name: "Cloud Metadata API", full: ["egress"], partial: ["siem"] },
        { id: "T1528", name: "Steal App Tokens", full: ["appsec", "mfa"], partial: ["siem"] }
      ]
    },
    {
      tactic: "Lateral Movement",
      techniques: [
        { id: "T1021", name: "Remote Services", full: ["seg", "mfa"], partial: ["siem"] },
        { id: "T1098", name: "Account Manipulation", full: ["mfa", "siem"], partial: ["appsec"] },
        { id: "T1210", name: "Internal Service Probe", full: ["seg"], partial: ["siem"] }
      ]
    },
    {
      tactic: "Exfiltration",
      techniques: [
        { id: "T1005", name: "Data from Local DB", full: ["appsec", "siem"], partial: ["seg"] },
        { id: "T1530", name: "Cloud Storage Access", full: ["appsec", "egress"], partial: ["siem"] },
        { id: "T1041", name: "Exfil Over Web/API", full: ["siem", "egress"], partial: ["waf"] }
      ]
    }
  ];

  const enabledControls = new Set(["waf", "appsec", "siem"]);

  function renderHeatmapControls() {
    const container = $("heatmapControls");
    if (!container) return;
    container.innerHTML = "";
    CONTROLS.forEach((ctrl) => {
      const btn = document.createElement("button");
      btn.className = "pill-toggle" + (enabledControls.has(ctrl.id) ? " on" : "");
      btn.textContent = (enabledControls.has(ctrl.id) ? "✓ " : "+ ") + ctrl.label;
      btn.onclick = () => {
        if (enabledControls.has(ctrl.id)) enabledControls.delete(ctrl.id);
        else enabledControls.add(ctrl.id);
        renderHeatmapControls();
        renderMitreMatrix();
      };
      container.appendChild(btn);
    });
  }

  function renderMitreMatrix() {
    const container = $("mitreMatrix");
    if (!container) return;
    container.innerHTML = "";

    let total = 0;
    let scoreSum = 0;

    MATRIX.forEach((col) => {
      const colDiv = document.createElement("div");
      colDiv.className = "mitre-col";
      colDiv.innerHTML = `<h3>${col.tactic}</h3>`;

      col.techniques.forEach((t) => {
        total++;
        const hasAllFull = t.full.every((c) => enabledControls.has(c));
        const hasAny = t.full.some((c) => enabledControls.has(c)) || t.partial.some((c) => enabledControls.has(c));

        let cls = "exposed";
        let label = "EXPOSED";
        if (hasAllFull) {
          cls = "covered";
          label = "COVERED";
          scoreSum += 1;
        } else if (hasAny) {
          cls = "partial";
          label = "PARTIAL";
          scoreSum += 0.5;
        }

        const tile = document.createElement("div");
        tile.className = `mitre-tile ${cls}`;
        tile.innerHTML = `<span class="tid">${t.id} · ${label}</span><strong>${t.name}</strong>`;
        colDiv.appendChild(tile);
      });

      container.appendChild(colDiv);
    });

    const pct = Math.round((scoreSum / total) * 100);
    const badge = $("mitreCoverageBadge");
    if (badge) {
      badge.textContent = `COVERAGE: ${pct}%`;
      badge.style.color = pct >= 75 ? "#86efac" : pct >= 45 ? "#fde68a" : "#fca5a5";
    }
  }

  // ---------- 2. SECURITY SCORE TREND CHART ----------
  const FALLBACK_HISTORY = [
    { date: "2026-10-12", score: 35, findings: 8 },
    { date: "2026-10-26", score: 50, findings: 6 },
    { date: "2026-11-09", score: 65, findings: 4 },
    { date: "2026-11-23", score: 80, findings: 2 },
    { date: "2026-12-07", score: 90, findings: 1 }
  ];

  function drawTrendChart(data) {
    const svg = $("trendChart");
    if (!svg || !data.length) return;

    const latest = data[data.length - 1];
    const badge = $("trendLatestBadge");
    if (badge) badge.textContent = `LATEST: ${latest.score}/100 (${latest.date})`;

    const w = 860;
    const h = 240;
    const padL = 52;
    const padR = 30;
    const padT = 24;
    const padB = 42;
    const plotW = w - padL - padR;
    const plotH = h - padT - padB;

    const xAt = (i) => padL + (data.length === 1 ? plotW / 2 : (i / (data.length - 1)) * plotW);
    const yAt = (score) => padT + plotH - (Math.max(0, Math.min(100, score)) / 100) * plotH;

    let markup = "";
    // Grid lines
    [0, 25, 50, 75, 100].forEach((val) => {
      const y = yAt(val);
      markup += `<line x1="${padL}" y1="${y}" x2="${w - padR}" y2="${y}" stroke="#1e293b" stroke-width="1" />`;
      markup += `<text x="${padL - 10}" y="${y + 4}" text-anchor="end" fill="#64748b" font-size="11" font-family="monospace">${val}</text>`;
    });

    const pts = data.map((d, i) => `${xAt(i)},${yAt(d.score)}`).join(" ");
    const areaPts = `${xAt(0)},${yAt(0)} ${pts} ${xAt(data.length - 1)},${yAt(0)}`;

    markup += `<polygon points="${areaPts}" fill="rgba(56, 189, 248, 0.14)" />`;
    markup += `<polyline points="${pts}" fill="none" stroke="#38bdf8" stroke-width="3" stroke-linejoin="round" />`;

    data.forEach((d, i) => {
      const cx = xAt(i);
      const cy = yAt(d.score);
      const color = d.score >= 75 ? "#22c55e" : d.score >= 50 ? "#f59e0b" : "#ef4444";
      markup += `<circle cx="${cx}" cy="${cy}" r="6" fill="#0b1220" stroke="${color}" stroke-width="3" />`;
      markup += `<text x="${cx}" y="${cy - 12}" text-anchor="middle" fill="#e2e8f0" font-size="12" font-weight="700" font-family="monospace">${d.score}</text>`;
      markup += `<text x="${cx}" y="${h - 14}" text-anchor="middle" fill="#94a3b8" font-size="11" font-family="monospace">${d.date}</text>`;
    });

    svg.innerHTML = markup;
  }

  async function loadTrendHistory() {
    try {
      const res = await fetch("history.json", { cache: "no-store" });
      if (!res.ok) throw new Error("fetch failed");
      const data = await res.json();
      drawTrendChart(Array.isArray(data) && data.length ? data : FALLBACK_HISTORY);
    } catch {
      drawTrendChart(FALLBACK_HISTORY);
    }
  }

  // ---------- 3. SOC ANALYST LOG INVESTIGATION CHALLENGE ----------
  const QUIZ_CASES = [
    {
      log: `2026-12-07T09:12:01Z waf-edge ALERT src=198.51.100.42 uri="/api/v1/login" status=401 rate=142/min user_agents=1 distinct_usernames=138`,
      question: "Τι επίθεση υποδεικνύει αυτό το log και ποια είναι η καλύτερη πρώτη άμυνα;",
      options: [
        "T1110.004 Credential Stuffing — Ενεργοποίηση Adaptive Rate Limiting & MFA",
        "T1552.005 Cloud Metadata SSRF — Ενεργοποίηση IMDSv2",
        "T1021 Lateral Movement — Κλείσιμο SMB ports",
        "LLM01 Prompt Injection — Προσθήκη Output DLP"
      ],
      correct: 0,
      explain: "142 αιτήματα/λεπτό από 1 IP προς 138 διαφορετικά usernames είναι κλασικό Credential Stuffing (MITRE T1110.004). Πρώτη άμυνα: Rate Limiting / Bot protection και MFA."
    },
    {
      log: `2026-12-07T09:18:44Z app-worker WARN outbound_fetch dst=169.254.169.254 path="/latest/meta-data/iam/security-credentials/" caller="/api/preview?url=..."`,
      question: "Ποιο είναι το κρίσιμο εύρημα εδώ και πώς το μπλοκάρεις άμεσα;",
      options: [
        "Cross-Site Scripting (XSS) — Προσθήκη X-Frame-Options",
        "SSRF προς Cloud Metadata (T1552.005) — Egress IP Pinning & υποχρεωτικό IMDSv2",
        "SQL Injection (T1190) — Μετάβαση σε NoSQL",
        "DDoS Volumetric — Αύξηση CPU containers"
      ],
      correct: 1,
      explain: "Η διεύθυνση 169.254.169.254 είναι το cloud instance metadata service. Το SSRF μπλοκάρεται με strict egress allowlist/IP pinning και IMDSv2."
    },
    {
      log: `2026-12-07T09:25:10Z api-gw WARN user_id=4102 requests=[GET /api/invoices/4103, GET /api/invoices/4104, ... GET /api/invoices/4199] status=200`,
      question: "Ποια ευπάθεια API εκμεταλλεύεται ο χρήστης 4102;",
      options: [
        "BOLA / IDOR (Broken Object Level Authorization) — Έλλειψη ελέγχου ιδιοκτησίας πόρου",
        "DNS Cache Poisoning — Ενεργοποίηση DNSSEC",
        "Weak TLS Cipher — Αναβάθμιση σε TLS 1.3",
        "Clickjacking — Προσθήκη Referrer-Policy"
      ],
      correct: 0,
      explain: "Ο αυθεντικοποιημένος χρήστης 4102 διαβάζει invoices άλλων χρηστών (4103..4199) με HTTP 200. Λύση: server-side Object-Level Authorization check + opaque UUIDs."
    },
    {
      log: `2026-12-07T09:31:02Z artex-agent ALERT tool_call="http_probe" target="https://unapproved-bank.example" policy_check="OUT_OF_SCOPE" source="fetched_html_comment"`,
      question: "Ποια κατηγορία OWASP LLM Top 10 συνέβη και τι την απέτρεψε;",
      options: [
        "LLM01 Indirect Prompt Injection + LLM08 Excessive Agency — Μπλοκαρίστηκε από ARTEX Scope Policy",
        "SQL Injection — Μπλοκαρίστηκε από ORM",
        "ARP Spoofing — Μπλοκαρίστηκε από VLAN",
        "Supply Chain Attack — Μπλοκαρίστηκε από npm audit"
      ],
      correct: 0,
      explain: "Κρυμμένη οδηγία μέσα σε HTML (Indirect Prompt Injection) προσπάθησε να στείλει τον agent εκτός scope. Το ARTEX Scope/Deny Policy απέτρεψε το tool call."
    },
    {
      log: `2026-12-07T09:40:19Z db-audit HIGH role="web_app" query="SELECT * FROM pg_shadow" result="DENIED_INSUFFICIENT_PRIVILEGE"`,
      question: "Ποιος αμυντικός μηχανισμός προστάτευσε τη βάση σε αυτό το log;",
      options: [
        "HTTP Strict Transport Security (HSTS)",
        "Least-Privilege Database Role Isolation",
        "Content-Security-Policy (CSP)",
        "CORS Allowlist"
      ],
      correct: 1,
      explain: "Ακόμα κι αν ένα query φτάσει στη βάση, ο λογαριασμός `web_app` δεν έχει δικαιώματα σε system/admin πίνακες (Least-Privilege DB Isolation)."
    }
  ];

  let quizIndex = 0;
  let quizScore = 0;

  function renderQuiz() {
    const body = $("quizBody");
    if (!body) return;

    $("quizScoreBadge").textContent = `SCORE: ${quizScore} / ${QUIZ_CASES.length}`;

    if (quizIndex >= QUIZ_CASES.length) {
      const rank =
        quizScore === 5 ? "🏆 Principal Purple Team Lead" :
        quizScore >= 3 ? "🛡️ Senior SOC Analyst" : "📘 Junior Blue Team Defender";

      $("quizProgressBadge").textContent = "COMPLETED";
      body.innerHTML = `
        <div class="copilot-card">
          <h3>Ολοκλήρωση SOC Challenge — ${rank}</h3>
          <p style="margin:0.5rem 0 1rem;">Τελική βαθμολογία: <strong>${quizScore} / ${QUIZ_CASES.length}</strong></p>
          <button id="quizRestartBtn" class="btn btn-primary">↺ Παίξε Ξανά</button>
        </div>`;
      $("quizRestartBtn").onclick = () => {
        quizIndex = 0;
        quizScore = 0;
        renderQuiz();
      };
      return;
    }

    const c = QUIZ_CASES[quizIndex];
    $("quizProgressBadge").textContent = `CASE ${quizIndex + 1} / ${QUIZ_CASES.length}`;

    body.innerHTML = `
      <div class="code-box">${c.log}</div>
      <p style="font-weight:600; font-size:0.95rem;">${c.question}</p>
      <div id="quizOpts" class="quiz-options"></div>
      <div id="quizFeedback" class="quiz-feedback hidden"></div>
      <div class="action-row">
        <button id="quizNextBtn" class="btn btn-primary hidden">Επόμενο Περιστατικό →</button>
      </div>`;

    const optsBox = $("quizOpts");
    c.options.forEach((optText, idx) => {
      const btn = document.createElement("button");
      btn.className = "quiz-opt";
      btn.textContent = optText;
      btn.onclick = () => {
        optsBox.querySelectorAll("button").forEach((b) => (b.disabled = true));
        const fb = $("quizFeedback");
        fb.classList.remove("hidden");
        if (idx === c.correct) {
          quizScore++;
          btn.classList.add("correct");
          fb.innerHTML = `✅ <strong>Σωστό!</strong> ${c.explain}`;
        } else {
          btn.classList.add("wrong");
          optsBox.children[c.correct].classList.add("correct");
          fb.innerHTML = `❌ <strong>Λάθος.</strong> ${c.explain}`;
        }
        $("quizScoreBadge").textContent = `SCORE: ${quizScore} / ${QUIZ_CASES.length}`;
        $("quizNextBtn").classList.remove("hidden");
      };
      optsBox.appendChild(btn);
    });

    $("quizNextBtn").onclick = () => {
      quizIndex++;
      renderQuiz();
    };
  }

  renderHeatmapControls();
  renderMitreMatrix();
  loadTrendHistory();
  renderQuiz();
})();
