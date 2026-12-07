# ARTEX Security Lab

[![Deploy Purple Team Simulator](https://github.com/karidasd/artex-security-lab/actions/workflows/pages.yml/badge.svg)](https://github.com/karidasd/artex-security-lab/actions/workflows/pages.yml)
[![ARTEX Automated Security Lab](https://github.com/karidasd/artex-security-lab/actions/workflows/artex-lab.yml/badge.svg)](https://github.com/karidasd/artex-security-lab/actions/workflows/artex-lab.yml)
[![AI Security PR Reviewer](https://github.com/karidasd/artex-security-lab/actions/workflows/pr-security-review.yml/badge.svg)](https://github.com/karidasd/artex-security-lab/actions/workflows/pr-security-review.yml)
[![Live Demo](https://img.shields.io/badge/Live%20Simulator-GitHub%20Pages-22c55e?style=flat&logo=github)](https://karidasd.github.io/artex-security-lab/)

An automated **GitHub-native AppSec & Purple Team Lab** integrating **[BaaRai/ARTEX](https://github.com/BaaRai/ARTEX)** workflows, an isolated **GitHub Actions Security Audit Lab**, and a live interactive **MITRE ATT&CK Intrusion & Defense Simulator** hosted on GitHub Pages.

### 🚀 [Launch Live Purple Team Simulator →](https://karidasd.github.io/artex-security-lab/)

[![ARTEX Security Lab — Purple Team Simulator Preview](docs/preview.svg)](https://karidasd.github.io/artex-security-lab/)

---

## Architecture

```mermaid
flowchart LR
    U[User / Schedule] --> GA[GitHub Actions Runner]
    GA -->|isolated-lab mode| JS[OWASP Juice Shop Container]
    GA -->|staging-url mode| ST[Your Authorized Staging App]
    GA -->|Optional LLM Secrets| AX[Upstream BaaRai/ARTEX Stack]
    GA --> AU[Defensive Posture Auditor]
    AU --> RP[GitHub Actions Summary & Artifacts]

    P[Push to main] --> GP[GitHub Pages]
    GP --> SIM[Interactive Purple Team Simulator]
```

## What's Included

1. **Interactive AI Purple Team & LLM Security Suite (`docs/` — Live on GitHub Pages)**
   * **🛡️ Kill-Chain Simulator:** 4 MITRE ATT&CK scenarios (*SQLi → Auth Bypass*, *Phishing → Credential Stuffing → Lateral Movement*, *SSRF → Cloud Metadata → IAM Escalation*, *API BOLA/IDOR → Data Harvesting*) with Blue Team defense toggles, live SVG graph, SIEM telemetry, EL/EN toggle, and Markdown report export.
   * **🤖 AI Planner & SOC Copilot:** Enter any app stack (e.g., *Next.js + Express + PostgreSQL + JWT + S3*) to generate an ARTEX-style Planner → Worker decomposition, Threat Model, Sigma YAML detection rule, and hardening code — works out-of-the-box offline **or live with your own Gemini / OpenAI API key (BYOK in browser `sessionStorage`)**.
   * **⚔️ Multi-Agent Arena (Red Planner vs Blue Defender):** Split-screen animated Purple Team loop where the Red Planner proposes scoped hypotheses and the Blue Defender responds in real time with Sigma rules and hardening patches.
   * **🔒 OWASP LLM Guardrails Lab:** Interactive sandbox for *Direct/Indirect Prompt Injection*, *Excessive Agency / Out-of-Scope Tool Calls*, and *Sensitive Data Leakage* with toggleable ARTEX Guardrails (System Prompt Isolation, Scope/Deny Policy, Human-in-the-Loop Gate, Output DLP Filter).
   * **🗺️ MITRE ATT&CK Heatmap & Security Score Trends:** Interactive 15-technique MITRE ATT&CK matrix that updates coverage dynamically as you toggle Blue Team controls, plus a live SVG **Security Score Trend Chart** fed by `docs/history.json` from GitHub Actions runs.
   * **🎯 SOC Analyst Challenge:** 5-round SIEM/HTTP/Cloud/LLM log investigation quiz with instant Blue Team explanations and final analyst ranking.

2. **Automated Security Lab, AI Auto-Remediation & AI PR Reviewer (`.github/workflows/`)**
   * Runs 100% inside GitHub Actions (no local Docker required).
   * **`artex-lab.yml`:** Spins up an isolated `bkimminich/juice-shop` container (or audits your authorized `staging-url`), generates **AI Auto-Remediation patches** (`scripts/ai_remediate.py`), updates `docs/history.json`, and optionally boots upstream `BaaRai/ARTEX`.
   * **`pr-security-review.yml`:** Automatically scans every Pull Request (`scripts/pr_security_review.py`) for accidental secret leaks and risky AppSec patterns, posting an AI-assisted review comment directly on the PR.

3. **Local Isolated Lab Target (`docker-compose.lab.yml`)**
   * Optional Docker Compose file to launch a local `127.0.0.1:3000` OWASP Juice Shop target if you ever run ARTEX locally.

---

## Quick Setup on GitHub (No Local Tools Needed)

### 1. Enable the Live Simulator (GitHub Pages)
1. Go to **Settings → Pages**.
2. Under **Build and deployment → Source**, select **GitHub Actions**.
3. Wait ~1 minute for the **Deploy Purple Team Simulator to GitHub Pages** workflow to finish, then open:
   `https://karidasd.github.io/artex-security-lab/`

### 2. Run the Automated Security Lab
1. Go to the **Actions** tab → **ARTEX Automated Security Lab**.
2. Click **Run workflow**.
3. Choose:
   * `isolated-lab` to test against an isolated OWASP Juice Shop container, or
   * `staging-url` and enter your own authorized staging URL.
4. View the generated **Security Assessment Report** directly in the workflow run's **Summary** tab (or download the `artex-security-lab-report` artifact).

### 3. (Optional) Connect an LLM API Key for BaaRai/ARTEX
To enable `boot_artex_engine: true`, add one of the following secrets in **Settings → Secrets and variables → Actions**:
* `OPENAI_API_KEY`
* `ANTHROPIC_API_KEY`
* `GEMINI_API_KEY`

Never commit `.env` files or API keys to the repository.

---

## Ethical & Authorized Use Notice

This repository is strictly for **educational, defensive, and authorized security testing** on isolated lab environments or systems you own and have explicit permission to test. Do not target third-party systems without written authorization.

## License

* This repository's simulator, scripts, and workflows are licensed under the **MIT License** (see `LICENSE`).
* Upstream **[BaaRai/ARTEX](https://github.com/BaaRai/ARTEX)** is licensed under **AGPL-3.0**.
