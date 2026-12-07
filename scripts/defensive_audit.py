#!/usr/bin/env python3
"""
Defensive HTTP Security Posture Auditor for ARTEX Security Lab.

Performs strictly passive, non-intrusive security posture checks on an
authorized target (or isolated local lab container) and generates a
structured Markdown + JSON report.
"""

import argparse
import datetime
import json
import os
import sys
import urllib.error
import urllib.parse
import urllib.request


SECURITY_HEADERS = [
    ("Content-Security-Policy", "High", "Add a strict Content-Security-Policy (CSP) header to mitigate XSS and data injection."),
    ("Strict-Transport-Security", "Medium", "Enable HSTS (max-age=31536000; includeSubDomains) on HTTPS endpoints."),
    ("X-Content-Type-Options", "Medium", "Set 'X-Content-Type-Options: nosniff' to prevent MIME-sniffing."),
    ("X-Frame-Options", "Medium", "Set 'X-Frame-Options: DENY' or CSP frame-ancestors to prevent clickjacking."),
    ("Referrer-Policy", "Low", "Set 'Referrer-Policy: strict-origin-when-cross-origin' or 'no-referrer'."),
    ("Permissions-Policy", "Low", "Restrict browser features (camera, microphone, geolocation) via Permissions-Policy."),
]


def fetch_url(url: str, timeout: int = 10):
    req = urllib.request.Request(
        url,
        headers={"User-Agent": "ARTEX-Security-Lab-Defensive-Audit/1.0"},
        method="GET",
    )
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            headers = {k.lower(): v for k, v in resp.getheaders()}
            raw_set_cookies = resp.headers.get_all("Set-Cookie") or []
            return resp.status, headers, raw_set_cookies, None
    except urllib.error.HTTPError as e:
        headers = {k.lower(): v for k, v in e.headers.items()}
        raw_set_cookies = e.headers.get_all("Set-Cookie") or []
        return e.code, headers, raw_set_cookies, None
    except Exception as exc:
        return None, {}, [], str(exc)


def audit_target(target_url: str):
    findings = []
    passed = []

    status, headers, cookies, error = fetch_url(target_url)
    if error:
        return {
            "target": target_url,
            "timestamp": datetime.datetime.now(datetime.timezone.utc).isoformat(),
            "reachable": False,
            "error": error,
            "score": 0,
            "findings": [],
            "passed": [],
        }

    # 1. Check standard defensive security headers
    for header_name, severity, recommendation in SECURITY_HEADERS:
        key = header_name.lower()
        if key in headers:
            passed.append({"check": f"Header: {header_name}", "value": headers[key][:120]})
        else:
            findings.append({
                "id": f"HDR-{header_name.upper().replace('-', '_')}",
                "title": f"Missing {header_name} header",
                "severity": severity,
                "evidence": f"HTTP {status} response from {target_url} did not include '{header_name}'.",
                "remediation": recommendation,
            })

    # 2. Check server version disclosure
    for leak_header in ("server", "x-powered-by"):
        if leak_header in headers:
            findings.append({
                "id": f"INFO-{leak_header.upper().replace('-', '_')}",
                "title": f"Technology/version banner exposed via '{leak_header}'",
                "severity": "Low",
                "evidence": f"{leak_header}: {headers[leak_header]}",
                "remediation": f"Strip or generalize the '{leak_header}' response header at the reverse proxy or web server.",
            })
        else:
            passed.append({"check": f"No '{leak_header}' banner leak", "value": "Not disclosed"})

    # 3. Check overly permissive CORS
    acao = headers.get("access-control-allow-origin")
    if acao == "*":
        findings.append({
            "id": "CORS-WILDCARD",
            "title": "Wildcard Access-Control-Allow-Origin (*)",
            "severity": "Medium",
            "evidence": f"Access-Control-Allow-Origin: {acao}",
            "remediation": "Restrict CORS to an explicit allowlist of trusted origins.",
        })
    else:
        passed.append({"check": "CORS policy", "value": acao or "Not wildcard"})

    # 4. Check cookie flags
    for cookie in cookies:
        cookie_lower = cookie.lower()
        cookie_name = cookie.split("=", 1)[0].strip()
        missing_flags = []
        if "httponly" not in cookie_lower:
            missing_flags.append("HttpOnly")
        if "samesite" not in cookie_lower:
            missing_flags.append("SameSite")
        if target_url.startswith("https://") and "secure" not in cookie_lower:
            missing_flags.append("Secure")
        if missing_flags:
            findings.append({
                "id": f"COOKIE-{cookie_name.upper()}",
                "title": f"Cookie '{cookie_name}' missing hardening flags ({', '.join(missing_flags)})",
                "severity": "Medium",
                "evidence": f"Set-Cookie: {cookie[:100]}",
                "remediation": f"Set {', '.join(missing_flags)} attributes on cookie '{cookie_name}'.",
            })

    # Compute posture score
    penalties = {"High": 20, "Medium": 10, "Low": 5}
    score = max(0, 100 - sum(penalties.get(f["severity"], 5) for f in findings))

    return {
        "target": target_url,
        "timestamp": datetime.datetime.now(datetime.timezone.utc).isoformat(),
        "reachable": True,
        "http_status": status,
        "score": score,
        "findings": findings,
        "passed": passed,
    }


def render_markdown(report: dict, mode: str, artex_status: str) -> str:
    lines = [
        "# ARTEX Security Lab — Automated Assessment Report",
        "",
        f"- **Timestamp (UTC):** `{report['timestamp']}`",
        f"- **Execution Mode:** `{mode}`",
        f"- **Target:** `{report['target']}`",
        f"- **ARTEX Engine Status:** `{artex_status}`",
    ]

    if not report["reachable"]:
        lines += [
            f"- **Status:** Unreachable (`{report['error']}`)",
            "",
            "> Could not connect to target URL. Verify the target is running and reachable.",
        ]
        return "\n".join(lines) + "\n"

    lines += [
        f"- **HTTP Status:** `{report['http_status']}`",
        f"- **Defensive Posture Score:** **{report['score']} / 100**",
        "",
        "## Findings",
        "",
    ]

    if not report["findings"]:
        lines.append("No passive HTTP posture issues detected.")
    else:
        lines += [
            "| Severity | ID | Finding | Remediation |",
            "| :--- | :--- | :--- | :--- |",
        ]
        for f in report["findings"]:
            lines.append(
                f"| **{f['severity']}** | `{f['id']}` | {f['title']} | {f['remediation']} |"
            )

    lines += ["", "## Passed Checks", ""]
    if not report["passed"]:
        lines.append("None.")
    else:
        for p in report["passed"]:
            lines.append(f"- **{p['check']}**: `{p['value']}`")

    return "\n".join(lines) + "\n"


def main():
    parser = argparse.ArgumentParser(description="ARTEX Security Lab Defensive Audit")
    parser.add_argument("--target", required=True, help="Authorized target URL")
    parser.add_argument("--mode", default="isolated-lab", help="Run mode")
    parser.add_argument("--artex-status", default="baseline-only", help="ARTEX status")
    parser.add_argument("--out-dir", default="reports", help="Output directory")
    args = parser.parse_args()

    os.makedirs(args.out_dir, exist_ok=True)
    report = audit_target(args.target)
    md = render_markdown(report, args.mode, args.artex_status)

    json_path = os.path.join(args.out_dir, "audit-report.json")
    md_path = os.path.join(args.out_dir, "audit-report.md")

    with open(json_path, "w", encoding="utf-8") as jf:
        json.dump(report, jf, indent=2)
    with open(md_path, "w", encoding="utf-8") as mf:
        mf.write(md)

    print(md)
    if not report["reachable"]:
        sys.exit(1)


if __name__ == "__main__":
    main()
