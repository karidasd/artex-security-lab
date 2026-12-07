#!/usr/bin/env python3
"""
Automated Security PR Reviewer for ARTEX Security Lab.

Scans changed files in a Pull Request for accidental secret leaks and common
AppSec anti-patterns, and optionally generates an AI summary using Gemini or
OpenAI when API keys are configured in GitHub Secrets.
"""

import argparse
import json
import os
import re
import subprocess
import urllib.request

RULES = [
    ("SECRET-OPENAI", "Critical", re.compile(r"sk-[A-Za-z0-9]{20,}"), "Possible OpenAI API key committed. Rotate key and move to GitHub Secrets."),
    ("SECRET-GEMINI", "Critical", re.compile(r"AIza[0-9A-Za-z\-_]{35}"), "Possible Google/Gemini API key committed. Rotate key and move to GitHub Secrets."),
    ("SECRET-GH", "Critical", re.compile(r"ghp_[A-Za-z0-9]{30,}"), "Possible GitHub Personal Access Token committed. Revoke immediately."),
    ("SECRET-AWS", "Critical", re.compile(r"AKIA[0-9A-Z]{16}"), "Possible AWS Access Key ID committed. Rotate credentials immediately."),
    ("CODE-EVAL", "High", re.compile(r"\beval\s*\("), "Avoid dynamic eval() execution; use safe parsers or explicit dispatch maps."),
    ("CODE-SHELL-TRUE", "High", re.compile(r"subprocess\.[a-zA-Z_]+\([^)]*shell\s*=\s*True"), "Avoid subprocess with shell=True; pass an argument list instead."),
    ("CODE-CORS-WILDCARD", "Medium", re.compile(r"Access-Control-Allow-Origin[\"']?\s*[:=]\s*[\"']\*[\"']"), "Avoid wildcard CORS (*); specify an explicit allowlist of trusted origins."),
    ("CODE-XSS-INNERHTML", "Medium", re.compile(r"dangerouslySetInnerHTML"), "Audit dangerouslySetInnerHTML usage and sanitize HTML with DOMPurify."),
]

IGNORE_PATHS = ("scripts/pr_security_review.py", ".git/", "docs/llm-modules.js")


def get_changed_files(base_ref: str):
    try:
        out = subprocess.check_output(
            ["git", "diff", "--name-only", f"{base_ref}...HEAD"],
            stderr=subprocess.DEVNULL,
            text=True,
        )
        files = [f.strip() for f in out.splitlines() if f.strip()]
        if files:
            return files
    except Exception:
        pass
    # Fallback: scan tracked files
    out = subprocess.check_output(["git", "ls-files"], text=True)
    return [f.strip() for f in out.splitlines() if f.strip()]


def scan_files(files):
    findings = []
    for path in files:
        if any(path.startswith(p) or path == p for p in IGNORE_PATHS):
            continue
        if not os.path.isfile(path):
            continue
        try:
            with open(path, "r", encoding="utf-8", errors="ignore") as fh:
                for lineno, line in enumerate(fh, start=1):
                    for rule_id, severity, pattern, msg in RULES:
                        if pattern.search(line):
                            findings.append({
                                "file": path,
                                "line": lineno,
                                "id": rule_id,
                                "severity": severity,
                                "message": msg,
                            })
        except Exception:
            continue
    return findings


def ai_summarize(findings):
    gemini_key = os.environ.get("GEMINI_API_KEY", "").strip()
    if not gemini_key or not findings:
        return None
    prompt = (
        "You are an automated AppSec PR reviewer. Summarize these static security findings "
        "in 3 concise bullet points with developer-friendly remediation advice:\n"
        + json.dumps(findings[:15], indent=2)
    )
    try:
        url = f"https://generativelanguage.googleapis.com/v1beta/models/gemini-2.5-flash:generateContent?key={gemini_key}"
        payload = json.dumps({"contents": [{"parts": [{"text": prompt}]}]}).encode("utf-8")
        req = urllib.request.Request(url, data=payload, headers={"Content-Type": "application/json"}, method="POST")
        with urllib.request.urlopen(req, timeout=25) as resp:
            data = json.loads(resp.read().decode("utf-8"))
            return data["candidates"][0]["content"]["parts"][0]["text"]
    except Exception:
        return None


def main():
    parser = argparse.ArgumentParser(description="ARTEX Automated PR Security Reviewer")
    parser.add_argument("--base", default="origin/main")
    parser.add_argument("--out", default="pr-security-review.md")
    args = parser.parse_args()

    files = get_changed_files(args.base)
    findings = scan_files(files)
    ai_notes = ai_summarize(findings)

    lines = [
        "## 🛡️ ARTEX Automated Security PR Review",
        "",
        f"- **Files Scanned:** `{len(files)}`",
        f"- **Findings Detected:** `{len(findings)}`",
        "",
    ]

    if not findings:
        lines.append("✅ **No secret leaks or high-risk AppSec patterns detected in this PR.**")
    else:
        lines += [
            "| Severity | Rule | Location | Recommendation |",
            "| :--- | :--- | :--- | :--- |",
        ]
        for f in findings:
            lines.append(f"| **{f['severity']}** | `{f['id']}` | `{f['file']}:{f['line']}` | {f['message']} |")

    if ai_notes:
        lines += ["", "### 🤖 AI Security Summary", "", ai_notes]

    md = "\n".join(lines) + "\n"
    with open(args.out, "w", encoding="utf-8") as fh:
        fh.write(md)
    print(md)


if __name__ == "__main__":
    main()
