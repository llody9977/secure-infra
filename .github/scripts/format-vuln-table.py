#!/usr/bin/env python3
"""Renders a markdown vulnerability report from a raw Trivy JSON report,
for embedding directly in a GitHub Release body (see create-release.sh).

Three parts:
  1. A summary -- packages affected, then a per-severity count table.
     Always fits, regardless of scale.
  2. A "Known Exploited / High EPSS" highlights table -- CISA KEV-listed
     findings and anything above this repo's own EPSS thresholds
     (config/scanning.env), i.e. exactly the signal
     30-evaluate-promotion.py's own policy actually gates on.
  3. The full finding list inside a collapsible <details> block -- some
     of these images have hundreds of findings (confirmed live:
     defectdojo-django has 859), so this stays out of the way by
     default but is still one click away, rather than only living in
     the attached trivy-report.json asset.

Both (2) and (3) share the same rendering: findings are split into a
"Fixed" group and a "No Fix Available" group (Debian testing/unstable
base images routinely have hundreds of findings with no fix yet --
that distinction matters more than the raw count), then grouped by
package within each -- a package built from one source with several
binary packages (e.g. perl / perl-base / perl-modules / libperl5.40)
routinely shares the same handful of CVEs, and listing that as one CVE
row per binary package makes the list look several times larger than
the actual number of distinct issues. Packages (and CVEs within a
package) are ordered by exploitation signal: ransomware-flagged KEV,
then any KEV, then EPSS descending -- the same signal the promotion
policy itself gates on. Fixed is listed before No Fix Available since
it's the immediately actionable set.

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


def fix_label(v):
    fixed = v.get("FixedVersion")
    return f"Available in {fixed}" if fixed else "No fix available"


def exploit_sort_key(v):
    return (
        0 if v.get("_ransomware") else 1 if v.get("_kev") else 2,
        -(v.get("_epss_score") or 0),
        SEVERITY_ORDER.index((v.get("Severity") or "UNKNOWN").upper()),
        v.get("VulnerabilityID", ""),
    )


def render_grouped(vulns):
    """Splits into Fixed / No Fix Available, grouped by package within
    each, ordered by exploitation signal. Returns a list of markdown
    lines."""
    lines = []
    fixed_vulns = [v for v in vulns if v.get("FixedVersion")]
    nofix_vulns = [v for v in vulns if not v.get("FixedVersion")]

    for label, subset in (("Fixed", fixed_vulns), ("No Fix Available", nofix_vulns)):
        by_pkg = {}
        for v in subset:
            by_pkg.setdefault(v.get("PkgName", ""), []).append(v)
        pkg_order = sorted(by_pkg, key=lambda p: min(exploit_sort_key(v) for v in by_pkg[p]))

        lines.append(f"#### {label} ({len(subset)} finding{'s' if len(subset) != 1 else ''} "
                     f"across {len(by_pkg)} package{'s' if len(by_pkg) != 1 else ''})")
        lines.append("")
        if not subset:
            lines.append("None.")
            lines.append("")
            continue
        for pkg in pkg_order:
            pkg_vulns = sorted(by_pkg[pkg], key=exploit_sort_key)
            installed = pkg_vulns[0].get("InstalledVersion") or "-"
            lines.append(f"**{pkg}** (installed `{installed}`)")
            lines.append("")
            lines.append("| CVE | Severity | Fix | EPSS | KEV |")
            lines.append("|---|---|---|---|---|")
            for v in pkg_vulns:
                cve = v.get("VulnerabilityID", "")
                sev = v.get("Severity", "")
                fix = fix_label(v)
                epss = fmt_epss(v.get("_epss_score"))
                kev = "Yes (ransomware)" if v.get("_ransomware") else ("Yes" if v.get("_kev") else "-")
                lines.append(f"| {cve} | {sev} | {fix} | {epss} | {kev} |")
            lines.append("")
    return lines


def main():
    trivy_path = sys.argv[1] if len(sys.argv) > 1 else "trivy-report.json"
    epss_csv = sys.argv[2] if len(sys.argv) > 2 and sys.argv[2] else None
    kev_json = sys.argv[3] if len(sys.argv) > 3 and sys.argv[3] else None
    epss_low = float(sys.argv[4]) if len(sys.argv) > 4 and sys.argv[4] else 0.10

    epss = load_epss(epss_csv) if epss_csv and os.path.isfile(epss_csv) else {}
    kev = load_kev(kev_json) if kev_json and os.path.isfile(kev_json) else {}

    vulns = load_vulnerabilities(trivy_path)
    enrich(vulns, epss, kev)

    print("### Vulnerability Summary")
    print()
    if not vulns:
        print("No vulnerabilities found.")
        return

    n_packages = len({v.get("PkgName", "") for v in vulns})
    print(f"**{n_packages} package{'s' if n_packages != 1 else ''} affected, "
          f"{len(vulns)} finding{'s' if len(vulns) != 1 else ''} total**")
    print()

    by_severity = {}
    for v in vulns:
        sev = (v.get("Severity") or "UNKNOWN").upper()
        by_severity[sev] = by_severity.get(sev, 0) + 1
    print("| Severity | Count |")
    print("|---|---|")
    for sev in SEVERITY_ORDER:
        if sev in by_severity:
            print(f"| {sev} | {by_severity[sev]} |")

    highlights = [v for v in vulns if v.get("_kev") or (v.get("_epss_score") or 0) >= epss_low]

    print()
    print(f"### Known Exploited (KEV) / High EPSS (>= {epss_low}) Findings")
    print()
    if not highlights:
        print("None -- no active KEV listing and no finding at or above this repo's EPSS threshold.")
    else:
        print("\n".join(render_grouped(highlights)))

    n_all_packages = len({v.get("PkgName", "") for v in vulns})
    print()
    print(f"<details><summary>Full vulnerability list, grouped by package "
          f"({len(vulns)} findings across {n_all_packages} packages)</summary>")
    print()
    print("\n".join(render_grouped(vulns)))
    print("</details>")


if __name__ == "__main__":
    main()
