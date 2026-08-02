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
"""
import argparse
import json
import ssl
import sys
import urllib.error
import urllib.request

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
    ap.add_argument("--dd-url", required=True)
    ap.add_argument("--admin-password-file", required=True)
    ap.add_argument("--app-criticality-file", required=True)
    ap.add_argument("--epss-low", type=float, required=True)
    ap.add_argument("--epss-hard-reject", type=float, required=True)
    ap.add_argument("repo", help="Harbor repo name = DefectDojo product name")
    args = ap.parse_args()

    with open(args.admin_password_file) as f:
        admin_password = f.read().strip()
    token = get_token(args.dd_url, admin_password)

    criticality, internet_facing = load_app_criticality(args.app_criticality_file, args.repo)
    findings = fetch_active_findings(args.dd_url, token, args.repo)
    print(f"{len(findings)} active findings for '{args.repo}' "
          f"(criticality={criticality}, internet_facing={internet_facing})", file=sys.stderr)

    reason = find_rejection(findings, internet_facing, args.epss_hard_reject, args.epss_low)
    if reason:
        print(f"REJECT: {reason}", file=sys.stderr)
        set_product_metadata(args.dd_url, token, args.repo, "promotion_decision", "rejected")
        set_product_metadata(args.dd_url, token, args.repo, "promotion_reason", reason)
        print("REJECT")
        return

    reason = "no KEV/ransomware match, no Critical/High finding above the EPSS threshold"
    print(f"PROMOTE: {reason}", file=sys.stderr)
    set_product_metadata(args.dd_url, token, args.repo, "promotion_decision", "approved")
    set_product_metadata(args.dd_url, token, args.repo, "promotion_reason", reason)
    print("PROMOTE")


if __name__ == "__main__":
    main()
