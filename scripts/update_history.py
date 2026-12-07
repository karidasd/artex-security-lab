#!/usr/bin/env python3
"""Appends the latest audit-report.json score into docs/history.json."""

import argparse
import json
import os


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--report", default="reports/audit-report.json")
    parser.add_argument("--history", default="docs/history.json")
    parser.add_argument("--max-entries", type=int, default=20)
    args = parser.parse_args()

    if not os.path.exists(args.report):
        return

    with open(args.report, "r", encoding="utf-8") as rf:
        report = json.load(rf)

    history = []
    if os.path.exists(args.history):
        with open(args.history, "r", encoding="utf-8") as hf:
            history = json.load(hf)

    entry = {
        "date": report.get("timestamp", "")[:10],
        "score": report.get("score", 0),
        "findings": len(report.get("findings", [])),
        "target": "isolated-lab" if "127.0.0.1" in report.get("target", "") else "staging-url",
    }
    history.append(entry)
    history = history[-args.max_entries :]

    with open(args.history, "w", encoding="utf-8") as hf:
        json.dump(history, hf, indent=2)
    print(f"Updated {args.history} ({len(history)} entries).")


if __name__ == "__main__":
    main()
