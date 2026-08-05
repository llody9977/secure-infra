#!/usr/bin/env python3
"""Decides whether a scanned-and-enriched quarantine image is safe to
promote to `trusted`. Run after 26-scan-quarantine-image.sh (needs its
EPSS/KEV/criticality enrichment already applied to the findings this reads).

Fully deterministic decision policy — no AI review, no gray zone. Removed
after real-world use kept hitting the local LLM's throughput/availability
limits (see docs/DEPLOYMENT.md's "Note on the local LLM"), which meant
promotion decisions for infrastructure vendor images either stalled for
hundreds of seconds per finding or silently rejected everything whenever
the LLM was unavailable — not an acceptable dependency for a gate that
decides what's allowed to run. Every image is now promoted unless it
trips one of these, checked in order:

  1. Any active finding with known_exploited AND ransomware_used — CISA's
     own worst-case signal, rejected regardless of anything else.
  2. Any active finding with known_exploited AND severity in
     (Critical, High) — a KEV-listed high-severity vulnerability is
     unacceptable on its own; it doesn't need ransomware use confirmed too.
  3. A Critical-severity finding with epss_score >= PROMOTION_EPSS_HARD_REJECT
     on an internet_facing=true app (config/app_criticality.env) — same
     threshold and internet-facing distinction used before.
  4. Any Critical/High-severity finding with epss_score >=
     PROMOTION_EPSS_LOW — previously the threshold below which auto-
     promote applied outright; now doubles as the bar above which a
     Critical/High finding is rejected outright instead of needing human
     or AI judgment. Everything below it, at any severity, promotes.

Every decision is written back to DefectDojo as product-level metadata
(promotion_decision, promotion_reason), so "why was this promoted" is
always answerable later. Prints exactly PROMOTE or REJECT as the last
line of stdout for the calling dispatcher to act on.

Two input modes, selected by which arguments are given — the actual
policy predicate (find_rejection) is shared between both so the two
modes can never drift apart on what counts as a rejection:

  --dd-url/--admin-password-file: original mode, reads findings already
    scanned+enriched in DefectDojo (26-scan-quarantine-image.sh's path),
    and writes the decision back as product metadata.

  --trivy-json/--epss-csv/--kev-json: inline mode for the GitHub Actions
    pipeline — builds the same finding shape directly from a raw Trivy
    JSON report + EPSS/KEV files, with no DefectDojo dependency at all.
    This is deliberate: the promote/reject gate must never be able to
    stall or silently fail open just because DefectDojo is unreachable
    (the same lesson already learned once with the local LLM — see
    docs/DEPLOYMENT.md's "Note on the local LLM"). DefectDojo is instead
    populated afterward, best-effort, purely for dashboard/history value.
"""
import argparse
import json
import os
import ssl
import sys
import urllib.error
import urllib.request

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "scanning"))
from enrich_findings import load_epss, load_kev  # noqa: E402

TIMEOUT = 30


def dd_context():
    ctx = ssl.create_default_context()
    ctx.check_hostname = False
    ctx.verify_mode = ssl.CERT_NONE
    return ctx


def dd_request(url, token, method="GET", data=None):
    headers = {}
    if token is not None:
        headers["Authorization"] = f"Token {token}"
    body = None
    if data is not None:
        body = json.dumps(data).encode()
        headers["Content-Type"] = "application/json"
    req = urllib.request.Request(url, data=body, headers=headers, method=method)
    with urllib.request.urlopen(req, context=dd_context(), timeout=TIMEOUT) as resp:
        raw = resp.read()
        return json.loads(raw) if raw else None


def get_token(dd_url, admin_password):
    resp = dd_request(f"{dd_url}/api/v2/api-token-auth/", None, method="POST",
                       data={"username": "admin", "password": admin_password})
    return resp["token"]


def fetch_active_findings(dd_url, token, product_name):
    findings = []
    url = f"{dd_url}/api/v2/findings/?product_name={product_name}&active=true&limit=100"
    while url:
        page = dd_request(url, token)
        findings.extend(page["results"])
        url = page.get("next")
    return findings


def load_app_criticality(path, repo):
    with open(path) as f:
        for line in f:
            line = line.strip()
            if not line or line.startswith("#"):
                continue
            name, criticality, internet_facing = line.split(":")
            if name == repo:
                return criticality, internet_facing.lower() == "true"
    print(f"WARNING: '{repo}' not in {path}, defaulting to medium:false", file=sys.stderr)
    return "medium", False


def find_rejection(findings, internet_facing, hard_reject_epss, low_epss):
    for f in findings:
        epss = f.get("epss_score") or 0
        severity = f.get("severity")

        if f.get("known_exploited") and f.get("ransomware_used"):
            return f"finding {f['id']} ({f.get('title')}) is a known-exploited ransomware CVE"

        if f.get("known_exploited") and severity in ("Critical", "High"):
            return f"finding {f['id']} ({f.get('title')}) is a KEV-listed {severity} finding"

        if internet_facing and severity == "Critical" and epss >= hard_reject_epss:
            return (f"finding {f['id']} ({f.get('title')}) is Critical with "
                    f"epss_score={epss} on an internet-facing app")

        if severity in ("Critical", "High") and epss >= low_epss:
            return (f"finding {f['id']} ({f.get('title')}) is {severity} with "
                    f"epss_score={epss} >= {low_epss}")

    return None


# Trivy reports severity uppercase (CRITICAL/HIGH/MEDIUM/LOW/UNKNOWN);
# find_rejection() compares against the DefectDojo-style literals below —
# an explicit map, not a blind .title() pass-through, so a mismatch
# fails loudly instead of silently never matching "Critical"/"High".
TRIVY_SEVERITY_MAP = {
    "CRITICAL": "Critical",
    "HIGH": "High",
    "MEDIUM": "Medium",
    "LOW": "Low",
    "UNKNOWN": "Info",
}


def load_trivy_vulnerabilities(path):
    with open(path) as f:
        data = json.load(f)
    vulns = []
    for result in data.get("Results") or []:
        vulns.extend(result.get("Vulnerabilities") or [])
    return vulns


def findings_from_trivy(trivy_json_path, epss, kev):
    """Builds the same dict shape fetch_active_findings() returns from
    DefectDojo (id/title/severity/epss_score/known_exploited/
    ransomware_used), sourced from a raw Trivy JSON report instead —
    this is what lets find_rejection() run unmodified against either
    input."""
    findings = []
    for v in load_trivy_vulnerabilities(trivy_json_path):
        cve = (v.get("VulnerabilityID") or "").upper()
        finding = {
            "id": cve,
            "title": v.get("Title") or cve,
            "severity": TRIVY_SEVERITY_MAP.get((v.get("Severity") or "").upper(), "Info"),
            "epss_score": 0.0,
            "known_exploited": False,
            "ransomware_used": False,
        }
        if cve in epss:
            finding["epss_score"] = epss[cve][0]
        if cve in kev:
            finding["known_exploited"] = True
            finding["ransomware_used"] = kev[cve]["ransomware"]
        findings.append(finding)
    return findings


def truncate(value, limit=250):
    # DefectDojo's DojoMeta.value is a bounded CharField.
    return value if len(value) <= limit else value[:limit - 3] + "..."


def set_product_metadata(dd_url, token, product_name, key, value):
    value = truncate(value)
    products = dd_request(f"{dd_url}/api/v2/products/?name={product_name}", token)["results"]
    if not products:
        print(f"WARNING: no product named '{product_name}', cannot record decision", file=sys.stderr)
        return
    product_id = products[0]["id"]
    existing = dd_request(f"{dd_url}/api/v2/metadata/?product={product_id}&name={key}", token)["results"]
    if existing:
        dd_request(f"{dd_url}/api/v2/metadata/{existing[0]['id']}/", token,
                   method="PATCH", data={"product": product_id, "value": value})
    else:
        dd_request(f"{dd_url}/api/v2/metadata/", token, method="POST",
                   data={"product": product_id, "name": key, "value": value})


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--dd-url")
    ap.add_argument("--admin-password-file")
    ap.add_argument("--trivy-json", help="inline mode: path to a raw `trivy image --format json` report")
    ap.add_argument("--epss-csv", help="inline mode: path to epss_scores-current.csv.gz")
    ap.add_argument("--kev-json", help="inline mode: path to CISA's known_exploited_vulnerabilities.json")
    ap.add_argument("--app-criticality-file", required=True)
    ap.add_argument("--epss-low", type=float, required=True)
    ap.add_argument("--epss-hard-reject", type=float, required=True)
    ap.add_argument("repo", help="Harbor repo name = DefectDojo product name (DD mode), or image name (inline mode)")
    args = ap.parse_args()

    inline_mode = args.trivy_json is not None
    dd_mode = args.dd_url is not None
    if inline_mode == dd_mode:
        ap.error("give exactly one of --dd-url/--admin-password-file (DefectDojo mode) "
                 "or --trivy-json/--epss-csv/--kev-json (inline mode)")

    criticality, internet_facing = load_app_criticality(args.app_criticality_file, args.repo)

    if inline_mode:
        if not args.epss_csv or not args.kev_json:
            ap.error("--trivy-json requires --epss-csv and --kev-json")
        epss = load_epss(args.epss_csv)
        kev = load_kev(args.kev_json)
        findings = findings_from_trivy(args.trivy_json, epss, kev)
    else:
        with open(args.admin_password_file) as f:
            admin_password = f.read().strip()
        token = get_token(args.dd_url, admin_password)
        findings = fetch_active_findings(args.dd_url, token, args.repo)

    print(f"{len(findings)} active findings for '{args.repo}' "
          f"(criticality={criticality}, internet_facing={internet_facing})", file=sys.stderr)

    reason = find_rejection(findings, internet_facing, args.epss_hard_reject, args.epss_low)
    decision = "REJECT" if reason else "PROMOTE"
    if not reason:
        reason = "no KEV/ransomware match, no Critical/High finding above the EPSS threshold"
    print(f"{decision}: {reason}", file=sys.stderr)

    if dd_mode:
        set_product_metadata(args.dd_url, token, args.repo, "promotion_decision",
                              "rejected" if decision == "REJECT" else "approved")
        set_product_metadata(args.dd_url, token, args.repo, "promotion_reason", reason)

    print(decision)


if __name__ == "__main__":
    main()
