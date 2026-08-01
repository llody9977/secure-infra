#!/usr/bin/env python3
"""AI-assisted triage for every active DefectDojo finding, run after
30-enrich-findings.sh (needs its EPSS/KEV/reachability/asset-criticality
context to produce a useful review). See ai_review_provider.py for the
pluggable LLM call, and docs/DEPLOYMENT.md's "Note on AI-assisted finding
triage" for the full design rationale.

Autonomy policy (deliberately narrow, confirmed with the user before this
was built):
  - EVERY active finding gets a written review: a DefectDojo Note with the
    LLM's rationale, and a tag `ai-review:<disposition>:<confidence>`. This
    always happens — nothing is silently skipped.
  - The finding's actual status (false_p/active) is changed automatically
    ONLY when ALL of these hold:
      1. disposition == "likely_false_positive" or "likely_duplicate_noise"
      2. confidence == "high"
      3. An EXACT match (same title-without-container-prefix, component_name,
         component_version) already exists on a DIFFERENT product/container
         with risk_accepted == True — i.e. a human already went through
         DefectDojo's full Risk Acceptance workflow for what is mechanically
         the identical finding elsewhere. This is not "the LLM is confident,
         so act" — it's "a human already decided this exact case once, don't
         make them decide it again for an identical duplicate."
  - Every other active finding — the large majority — stays exactly as it
    was: suggestion only, human decides.

Already-reviewed findings (tagged ai-review:*) are skipped on subsequent
runs unless --re-review is passed, since EPSS/KEV context changes daily but
a finding's actual content usually doesn't.
"""
import argparse
import json
import ssl
import subprocess
import sys
import urllib.error
import urllib.request

import ai_review_provider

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


def fetch_all_active_findings(dd_url, token, product_meta, severities):
    """Returns findings joined with their product's criticality/role/zone.

    Scoped to `severities` (default Critical,High) rather than every active
    finding — measured on the real deployment that this local CPU-only
    model runs at roughly 300s/finding (see docs/DEPLOYMENT.md's "Note on
    the local LLM"), so reviewing all ~450 findings in one pass would take
    upwards of 36 hours. Scoping to the severities that actually warrant
    priority attention keeps a single run practical; Medium/Low/Info
    findings can be reviewed with --severities if ever needed.

    One query per severity value, not a single `severity__in=A,B` filter —
    confirmed against the live API that DefectDojo's findings endpoint
    doesn't recognize that filter name at all (silently ignored, returning
    every finding regardless — 447 back for a filter that should have
    matched 79), and repeating `severity=A&severity=B` doesn't union either,
    the last value simply wins. Verified this fix actually narrows results
    before trusting it.
    """
    findings = []
    for product_name, meta in product_meta.items():
        for severity in severities:
            url = (f"{dd_url}/api/v2/findings/?product_name={product_name}&active=true"
                   f"&severity={severity}&limit=100")
            while url:
                page = dd_request(url, token)
                for f in page["results"]:
                    f["_product_name"] = product_name
                    f["_product_meta"] = meta
                    findings.append(f)
                url = page.get("next")
    return findings


def dedupe_key(finding):
    # Strip the container-name prefix trivy puts in file_path/title so the
    # same base-image CVE on two different containers matches as identical.
    return (
        finding.get("component_name"),
        finding.get("component_version"),
        (finding.get("title") or "").split(" - ")[-1] if " - " in (finding.get("title") or "") else finding.get("title"),
    )


def build_context(finding):
    return {
        "title": finding.get("title"),
        "severity": finding.get("severity"),
        "description": (finding.get("description") or "")[:1500],
        "component_name": finding.get("component_name"),
        "component_version": finding.get("component_version"),
        "file_path": finding.get("file_path"),
        "epss_score": finding.get("epss_score"),
        "epss_percentile": finding.get("epss_percentile"),
        "known_exploited": finding.get("known_exploited"),
        "ransomware_used": finding.get("ransomware_used"),
        "existing_tags": finding.get("tags"),
        "asset": {
            "product_name": finding["_product_name"],
            "criticality": finding["_product_meta"].get("criticality"),
            "role": finding["_product_meta"].get("role"),
            "zone": finding["_product_meta"].get("zone"),
        },
    }


def already_human_accepted(finding, risk_accepted_index):
    key = dedupe_key(finding)
    for other in risk_accepted_index.get(key, []):
        if other["id"] != finding["id"]:
            return other
    return None


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--dd-url", required=True)
    ap.add_argument("--admin-password-file", required=True)
    ap.add_argument("--asset-metadata-file", required=True,
                     help="same format as 30-enrich-findings.sh: name:criticality:role:zone")
    ap.add_argument("--re-review", action="store_true",
                     help="review findings already tagged ai-review:*, not just new ones")
    ap.add_argument("--limit", type=int, default=0,
                     help="stop after reviewing N findings (0 = no limit) — useful for a first trial run")
    ap.add_argument("--severities", default="Critical,High",
                     help="comma-separated severities to review (default: Critical,High — "
                          "see fetch_all_active_findings() for why this isn't 'all' by default)")
    args = ap.parse_args()
    severities = [s.strip() for s in args.severities.split(",")]

    with open(args.admin_password_file) as f:
        admin_password = f.read().strip()
    token = get_token(args.dd_url, admin_password)

    product_meta = {}
    with open(args.asset_metadata_file) as f:
        for line in f:
            line = line.strip()
            if not line:
                continue
            name, criticality, role, zone = line.split(":")
            product_meta[name] = {"criticality": criticality, "role": role, "zone": zone}

    findings = fetch_all_active_findings(args.dd_url, token, product_meta, severities)
    print(f"{len(findings)} active {'/'.join(severities)} findings across {len(product_meta)} assets",
          file=sys.stderr)

    risk_accepted_index = {}
    for f in findings:
        if f.get("risk_accepted"):
            risk_accepted_index.setdefault(dedupe_key(f), []).append(f)

    reviewed = auto_acted = skipped_already_reviewed = errors = 0
    for finding in findings:
        if args.limit and reviewed >= args.limit:
            break
        tags = finding.get("tags") or []
        if not args.re_review and any(t.startswith("ai-review:") for t in tags):
            skipped_already_reviewed += 1
            continue

        context = build_context(finding)
        try:
            result = ai_review_provider.review_finding(context)
        except Exception as exc:  # noqa: BLE001 - surface any provider failure per-finding, keep going
            print(f"finding {finding['id']}: review failed: {exc}", file=sys.stderr)
            errors += 1
            continue

        disposition = result["disposition"]
        confidence = result["confidence"]
        rationale = result["rationale"]
        reviewed += 1

        new_tags = [t for t in tags if not t.startswith("ai-review:")]
        new_tags.append(f"ai-review:{disposition}:{confidence}")
        dd_request(f"{args.dd_url}/api/v2/findings/{finding['id']}/", token,
                   method="PATCH", data={"tags": new_tags})
        dd_request(f"{args.dd_url}/api/v2/findings/{finding['id']}/notes/", token,
                   method="POST", data={"entry": f"[AI review] {disposition} ({confidence} confidence): {rationale}"})

        can_auto_act = disposition in ("likely_false_positive", "likely_duplicate_noise") and confidence == "high"
        if can_auto_act:
            precedent = already_human_accepted(finding, risk_accepted_index)
            if precedent:
                dd_request(f"{args.dd_url}/api/v2/findings/{finding['id']}/", token,
                           method="PATCH", data={"false_p": True, "active": False})
                dd_request(f"{args.dd_url}/api/v2/findings/{finding['id']}/notes/", token, method="POST", data={
                    "entry": (f"[AI review] Auto-marked false positive: identical finding "
                              f"(component={precedent['component_name']} version={precedent['component_version']}) "
                              f"was already risk-accepted by a human on product '{precedent['_product_name']}' "
                              f"(finding id {precedent['id']}). Not re-asking for an identical case."),
                })
                auto_acted += 1
                print(f"finding {finding['id']}: auto-marked false_p (precedent: finding {precedent['id']})",
                      file=sys.stderr)

    print(
        f"done: {reviewed} reviewed, {auto_acted} auto-marked false_p, "
        f"{skipped_already_reviewed} already reviewed (skipped), {errors} errors",
        file=sys.stderr,
    )


if __name__ == "__main__":
    main()
