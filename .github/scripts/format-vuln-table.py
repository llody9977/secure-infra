#!/usr/bin/env python3
"""Renders a markdown vulnerability report from a raw Trivy JSON report,
for embedding directly in a GitHub Release body (see create-release.sh).

Three parts:
  1. A per-severity count table -- always fits, regardless of scale.
  2. A "Known Exploited / High EPSS" highlights table -- CISA KEV-listed
     findings and anything above this repo's own EPSS thresholds
     (config/scanning.env), i.e. exactly the signal
     30-evaluate-promotion.py's own policy actually gates on. Usually
     short enough to show without collapsing.
  3. The full finding list (every severity, every finding) inside a
     collapsible <details> block -- some of these images have hundreds
     of findings (confirmed live: defectdojo-django has 855), so this
     stays out of the way by default but is still one click away,
     rather than only living in the attached trivy-report.json asset.

EPSS score and KEV/ransomware status are optional -- if the epss-csv/
kev-json arguments aren't given, those columns just read "-" rather
than failing. Reuses enrich_findings.py's own load_epss/load_kev
(stdlib-only, CVE-keyed) instead of re-implementing CSV/JSON parsing
a second time.
"""
import json
import os
import sys

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "..",
                                 "scripts", "services", "scanning"))
from enrich_findings import load_epss, load_kev  # noqa: E402

SEVERITY_ORDER = ["CRITICAL", "HIGH", "MEDIUM", "LOW", "UNKNOWN"]


def load_vulnerabilities(path):
    with open(path) as f:
        data = json.load(f)
    vulns = []
    for result in data.get("Results") or []:
        vulns.extend(result.get("Vulnerabilities") or [])
    return vulns


def enrich(vulns, epss, kev):
    for v in vulns:
        cve = (v.get("VulnerabilityID") or "").upper()
        v["_epss_score"] = epss.get(cve, (None, None))[0]
        kev_entry = kev.get(cve)
        v["_kev"] = kev_entry is not None
        v["_ransomware"] = bool(kev_entry and kev_entry.get("ransomware"))
    return vulns


def fmt_epss(score):
    return f"{score:.3f}" if score is not None else "-"


def row(v):
    cve = v.get("VulnerabilityID", "")
    sev = v.get("Severity", "")
    pkg = v.get("PkgName", "")
    installed = v.get("InstalledVersion", "")
    fixed = v.get("FixedVersion") or "-"
    epss = fmt_epss(v.get("_epss_score"))
    kev = "Yes (ransomware)" if v.get("_ransomware") else ("Yes" if v.get("_kev") else "-")
    return f"| {cve} | {sev} | {pkg} | {installed} | {fixed} | {epss} | {kev} |"


def main():
    trivy_path = sys.argv[1] if len(sys.argv) > 1 else "trivy-report.json"
    epss_csv = sys.argv[2] if len(sys.argv) > 2 and sys.argv[2] else None
    kev_json = sys.argv[3] if len(sys.argv) > 3 and sys.argv[3] else None
    epss_low = float(sys.argv[4]) if len(sys.argv) > 4 and sys.argv[4] else 0.10

    epss = load_epss(epss_csv) if epss_csv and os.path.isfile(epss_csv) else {}
    kev = load_kev(kev_json) if kev_json and os.path.isfile(kev_json) else {}

    vulns = load_vulnerabilities(trivy_path)
    enrich(vulns, epss, kev)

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

    highlights = [v for v in vulns if v.get("_kev") or (v.get("_epss_score") or 0) >= epss_low]
    highlights.sort(key=lambda v: (
        0 if v.get("_ransomware") else 1 if v.get("_kev") else 2,
        -(v.get("_epss_score") or 0),
    ))

    print()
    print(f"### Known Exploited (KEV) / High EPSS (>= {epss_low}) Findings")
    print()
    if not highlights:
        print("None -- no active KEV listing and no finding at or above this repo's EPSS threshold.")
    else:
        print("| CVE | Severity | Package | Installed | Fixed | EPSS | KEV |")
        print("|---|---|---|---|---|---|---|")
        for v in highlights:
            print(row(v))

    all_sorted = sorted(vulns, key=lambda v: (
        SEVERITY_ORDER.index((v.get("Severity") or "UNKNOWN").upper()),
        -(v.get("_epss_score") or 0),
        v.get("VulnerabilityID", ""),
    ))

    print()
    print(f"<details><summary>Full vulnerability list ({len(all_sorted)} findings)</summary>")
    print()
    print("| CVE | Severity | Package | Installed | Fixed | EPSS | KEV |")
    print("|---|---|---|---|---|---|---|")
    for v in all_sorted:
        print(row(v))
    print()
    print("</details>")


if __name__ == "__main__":
    main()
