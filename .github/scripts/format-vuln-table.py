#!/usr/bin/env python3
"""Renders a markdown vulnerability summary + top-findings table from a
raw Trivy JSON report, for embedding directly in a GitHub Release body
(see create-release.sh). Some of these images have hundreds of findings
(confirmed live: defectdojo-django has 855) -- a full dump would make
the release page unreadable, so this always shows a per-severity count
table (fits regardless of scale) plus a capped table of the
Critical/High findings specifically, since those are what's actually
actionable. The full list always ships as the attached trivy-report.json
asset; this is a human-scannable digest, not a replacement for it.
"""
import json
import sys

MAX_ROWS = 25
SEVERITY_ORDER = ["CRITICAL", "HIGH", "MEDIUM", "LOW", "UNKNOWN"]


def main():
    path = sys.argv[1] if len(sys.argv) > 1 else "trivy-report.json"
    with open(path) as f:
        data = json.load(f)

    vulns = []
    for result in data.get("Results") or []:
        vulns.extend(result.get("Vulnerabilities") or [])

    by_severity = {}
    for v in vulns:
        sev = (v.get("Severity") or "UNKNOWN").upper()
        by_severity[sev] = by_severity.get(sev, 0) + 1

    print("### Vulnerability Summary")
    print()
    if not vulns:
        print("No vulnerabilities found.")
        return
    print("| Severity | Count |")
    print("|---|---|")
    for sev in SEVERITY_ORDER:
        if sev in by_severity:
            print(f"| {sev} | {by_severity[sev]} |")
    print()
    print(f"**Total: {len(vulns)}**")

    critical_high = [v for v in vulns if (v.get("Severity") or "").upper() in ("CRITICAL", "HIGH")]
    critical_high.sort(key=lambda v: (
        SEVERITY_ORDER.index((v.get("Severity") or "UNKNOWN").upper()),
        v.get("VulnerabilityID", ""),
    ))

    if not critical_high:
        return
    print()
    print("### Critical & High Findings")
    print()
    print("| CVE | Severity | Package | Installed | Fixed |")
    print("|---|---|---|---|---|")
    for v in critical_high[:MAX_ROWS]:
        cve = v.get("VulnerabilityID", "")
        sev = v.get("Severity", "")
        pkg = v.get("PkgName", "")
        installed = v.get("InstalledVersion", "")
        fixed = v.get("FixedVersion") or "-"
        print(f"| {cve} | {sev} | {pkg} | {installed} | {fixed} |")
    remaining = len(critical_high) - MAX_ROWS
    if remaining > 0:
        print()
        print(f"...and {remaining} more Critical/High finding(s). Full list: see the attached `trivy-report.json`.")


if __name__ == "__main__":
    main()
