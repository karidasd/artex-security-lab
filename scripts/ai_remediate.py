#!/usr/bin/env python3
"""
AI Auto-Remediation Generator for ARTEX Security Lab.

Reads reports/audit-report.json and produces an Executive Summary plus
ready-to-apply hardening patches (Nginx / Express / Next.js).
- Uses GEMINI_API_KEY or OPENAI_API_KEY when present in environment/GitHub Secrets.
- Falls back cleanly to deterministic remediation templates when no API key is set.
"""

import argparse
import json
import os
import urllib.request


def call_gemini(api_key: str, prompt: str) -> str:
    url = (
        "https://generativelanguage.googleapis.com/v1beta/models/"
        f"gemini-2.5-flash:generateContent?key={api_key}"
    )
    payload = json.dumps({"contents": [{"parts": [{"text": prompt}]}]}).encode("utf-8")
    req = urllib.request.Request(
        url, data=payload, headers={"Content-Type": "application/json"}, method="POST"
    )
    with urllib.request.urlopen(req, timeout=30) as resp:
        data = json.loads(resp.read().decode("utf-8"))
        return data["candidates"][0]["content"]["parts"][0]["text"]


def call_openai(api_key: str, prompt: str) -> str:
    url = "https://api.openai.com/v1/chat/completions"
    payload = json.dumps(
        {
            "model": "gpt-4o-mini",
            "messages": [
                {
                    "role": "system",
                    "content": "You are a senior Blue Team AppSec engineer. Provide concise, actionable defensive remediation.",
                },
                {"role": "user", "content": prompt},
            ],
            "temperature": 0.2,
        }
    ).encode("utf-8")
    req = urllib.request.Request(
        url,
        data=payload,
        headers={
            "Content-Type": "application/json",
            "Authorization": f"Bearer {api_key}",
        },
        method="POST",
    )
    with urllib.request.urlopen(req, timeout=30) as resp:
        data = json.loads(resp.read().decode("utf-8"))
        return data["choices"][0]["message"]["content"]


def deterministic_remediation(report: dict) -> str:
    findings = report.get("findings", [])
    score = report.get("score", 0)
    lines = [
        "## AI Auto-Remediation & Hardening Patches (Template Fallback)",
        "",
        f"> **Posture Score:** `{score}/100` — Add `GEMINI_API_KEY` or `OPENAI_API_KEY` in GitHub Secrets for live LLM-tailored remediation.",
        "",
    ]
    if not findings:
        lines.append("All baseline passive checks passed. No immediate header/CORS patches required.")
        return "\n".join(lines) + "\n"

    lines += [
        "### Recommended Nginx Hardening Snippet",
        "```nginx",
        "add_header Content-Security-Policy \"default-src 'self'; frame-ancestors 'none';\" always;",
        "add_header Strict-Transport-Security \"max-age=31536000; includeSubDomains\" always;",
        "add_header X-Content-Type-Options \"nosniff\" always;",
        "add_header X-Frame-Options \"DENY\" always;",
        "add_header Referrer-Policy \"strict-origin-when-cross-origin\" always;",
        "add_header Permissions-Policy \"camera=(), microphone=(), geolocation=()\" always;",
        "server_tokens off;",
        "```",
        "",
        "### Recommended Express.js / Node Middleware",
        "```js",
        "import helmet from 'helmet';",
        "app.disable('x-powered-by');",
        "app.use(helmet());",
        "```",
    ]
    return "\n".join(lines) + "\n"


def main():
    parser = argparse.ArgumentParser(description="ARTEX AI Auto-Remediation Generator")
    parser.add_argument("--report", default="reports/audit-report.json")
    parser.add_argument("--out", default="reports/ai-remediation.md")
    args = parser.parse_args()

    if not os.path.exists(args.report):
        print(f"Report not found: {args.report}")
        return

    with open(args.report, "r", encoding="utf-8") as f:
        report = json.load(f)

    prompt = (
        "Analyze this defensive HTTP security audit JSON and output Markdown with:\n"
        "1. A 3-bullet Executive Summary\n"
        "2. Top prioritized fixes\n"
        "3. Ready-to-paste Nginx and Express.js hardening snippets.\n\n"
        f"Audit JSON:\n{json.dumps(report, indent=2)}"
    )

    gemini_key = os.environ.get("GEMINI_API_KEY", "").strip()
    openai_key = os.environ.get("OPENAI_API_KEY", "").strip()
    content = None

    if gemini_key:
        try:
            content = "## AI Auto-Remediation (Powered by Gemini)\n\n" + call_gemini(gemini_key, prompt) + "\n"
        except Exception as exc:
            print(f"Gemini API call failed ({exc}); falling back to template.")
    elif openai_key:
        try:
            content = "## AI Auto-Remediation (Powered by OpenAI)\n\n" + call_openai(openai_key, prompt) + "\n"
        except Exception as exc:
            print(f"OpenAI API call failed ({exc}); falling back to template.")

    if not content:
        content = deterministic_remediation(report)

    with open(args.out, "w", encoding="utf-8") as out:
        out.write(content)
    print(content)


if __name__ == "__main__":
    main()
