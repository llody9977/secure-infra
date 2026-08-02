#!/usr/bin/env python3
"""Decides whether a scanned-and-enriched quarantine image is safe to
promote to `trusted`. Run after 26-scan-quarantine-image.sh (needs its
EPSS/KEV/criticality enrichment already applied to the findings this reads).

Decision policy (confirmed with the user before this was built — no human
approval gate; the AI review's verdict is acted on directly):

  1. HARD REJECT, never overridden by the AI review: any active finding
     with known_exploited AND ransomware_used, or a Critical-severity
     finding with epss_score >= PROMOTION_EPSS_HARD_REJECT on an
     internet_facing=true app (config/app_criticality.env).

  2. AUTO-PROMOTE, skips AI review entirely: no active Critical/High
     findings, no known_exploited, and every finding's epss_score (missing
     = 0) is below PROMOTION_EPSS_LOW. No ambiguity to adjudicate.

  3. GRAY ZONE (everything else): every remaining active finding gets
     reviewed by ai_review_provider.review_finding() exactly as
     40-ai-review.py already reviews Critical/High findings elsewhere —
     same system prompt, same disposition/confidence contract, reused
     unmodified. A finding only counts as "clears this gate" if its
     disposition is likely_false_positive/likely_duplicate_noise AND its
     confidence is NOT low — a low-confidence or needs_more_info verdict
     is treated as inconclusive, which rejects, not promotes. If every
     gray-zone finding clears, the image promotes; otherwise it's rejected.

Every decision is written back to DefectDojo as product-level metadata
(promotion_decision, promotion_reason) plus the usual per-finding
ai-review:<disposition>:<confidence> tag+note for anything the AI actually
reviewed, so "why was this promoted" is always answerable later. Prints
exactly PROMOTE or REJECT as the last line of stdout for the calling
dispatcher to act on.
"""
import argparse
import json
import os
import ssl
import sys
import urllib.error
import urllib.request

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "scanning"))
import ai_review_provider  # noqa: E402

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


def hard_reject(findings, internet_facing, hard_reject_epss):
    for f in findings:
        if f.get("known_exploited") and f.get("ransomware_used"):
            return f"finding {f['id']} ({f.get('title')}) is a known-exploited ransomware CVE"
        if (internet_facing and f.get("severity") == "Critical"
                and (f.get("epss_score") or 0) >= hard_reject_epss):
            return (f"finding {f['id']} ({f.get('title')}) is Critical with "
                    f"epss_score={f.get('epss_score')} on an internet-facing app")
    return None


def clearly_low_risk(findings, low_epss):
    for f in findings:
        if f.get("severity") in ("Critical", "High"):
            return False
        if f.get("known_exploited"):
            return False
        if (f.get("epss_score") or 0) >= low_epss:
            return False
    return True


def build_context(finding, repo, criticality, internet_facing):
    return {
        "title": finding.get("title"),
        "severity": finding.get("severity"),
        "description": (finding.get("description") or "")[:1500],
        "component_name": finding.get("component_name"),
        "component_version": finding.get("component_version"),
        "epss_score": finding.get("epss_score"),
        "epss_percentile": finding.get("epss_percentile"),
        "known_exploited": finding.get("known_exploited"),
        "ransomware_used": finding.get("ransomware_used"),
        "asset": {"product_name": repo, "criticality": criticality,
                  "role": "quarantine-image", "internet_facing": internet_facing},
    }


def truncate(value, limit=250):
    # DefectDojo's DojoMeta.value is a bounded CharField — a rejection
    # reason that joins one message per gray-zone finding (e.g. every
    # finding timing out during an LLM outage) can trivially exceed it,
    # which previously crashed this script with an unhandled 400 right
    # after the actual promote/reject decision had already been made
    # correctly. The full per-finding detail already lives in each
    # finding's own note (see the per-finding dd_request calls above) —
    # this field only needs to be skimmable.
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

    reason = hard_reject(findings, internet_facing, args.epss_hard_reject)
    if reason:
        print(f"HARD REJECT: {reason}", file=sys.stderr)
        set_product_metadata(args.dd_url, token, args.repo, "promotion_decision", "rejected")
        set_product_metadata(args.dd_url, token, args.repo, "promotion_reason", reason)
        print("REJECT")
        return

    if clearly_low_risk(findings, args.epss_low):
        reason = "no Critical/High findings, no known-exploited CVEs, all EPSS scores below threshold"
        print(f"AUTO-PROMOTE: {reason}", file=sys.stderr)
        set_product_metadata(args.dd_url, token, args.repo, "promotion_decision", "approved")
        set_product_metadata(args.dd_url, token, args.repo, "promotion_reason", reason)
        print("PROMOTE")
        return

    print("GRAY ZONE: deferring to AI review per finding", file=sys.stderr)
    all_clear = True
    reasons = []
    for finding in findings:
        context = build_context(finding, args.repo, criticality, internet_facing)
        try:
            result = ai_review_provider.review_finding(context)
        except Exception as exc:  # noqa: BLE001 - a failed review is inconclusive, not a pass
            print(f"finding {finding['id']}: review failed: {exc}", file=sys.stderr)
            all_clear = False
            reasons.append(f"finding {finding['id']}: review failed ({exc})")
            continue

        disposition, confidence, rationale = result["disposition"], result["confidence"], result["rationale"]
        tags = [t for t in (finding.get("tags") or []) if not t.startswith("ai-review:")]
        tags.append(f"ai-review:{disposition}:{confidence}")
        dd_request(f"{args.dd_url}/api/v2/findings/{finding['id']}/", token,
                   method="PATCH", data={"tags": tags})
        dd_request(f"{args.dd_url}/api/v2/findings/{finding['id']}/notes/", token,
                   method="POST", data={"entry": f"[Promotion review] {disposition} ({confidence} confidence): {rationale}"})

        clears = disposition in ("likely_false_positive", "likely_duplicate_noise") and confidence != "low"
        if not clears:
            all_clear = False
            reasons.append(f"finding {finding['id']}: {disposition} ({confidence} confidence)")

    decision = "approved" if all_clear else "rejected"
    reason = "all gray-zone findings cleared AI review" if all_clear else "; ".join(reasons)
    print(f"{'AUTO-PROMOTE' if all_clear else 'REJECT'} (gray zone): {reason}", file=sys.stderr)
    set_product_metadata(args.dd_url, token, args.repo, "promotion_decision", decision)
    set_product_metadata(args.dd_url, token, args.repo, "promotion_reason", reason)
    print("PROMOTE" if all_clear else "REJECT")


if __name__ == "__main__":
    main()
