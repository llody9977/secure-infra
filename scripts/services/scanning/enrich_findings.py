#!/usr/bin/env python3
"""Enrich DefectDojo findings with residual-risk signal Trivy alone doesn't
provide (EPSS, CISA KEV/ransomware status, a best-effort reachability tag),
and tag each scanned asset (Product) with business criticality + role/zone
metadata. Invoked by 30-enrich-findings.sh — see that script and
docs/DEPLOYMENT.md's "Note on residual-risk enrichment" for the full design
rationale. Stdlib only, no pip dependencies, to match this repo's minimal
per-container footprint.
"""
import argparse
import csv
import gzip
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
    headers = {"Authorization": f"Token {token}"}
    body = None
    if data is not None:
        body = json.dumps(data).encode()
        headers["Content-Type"] = "application/json"
    req = urllib.request.Request(url, data=body, headers=headers, method=method)
    with urllib.request.urlopen(req, context=dd_context(), timeout=TIMEOUT) as resp:
        raw = resp.read()
        return json.loads(raw) if raw else None


def load_epss(path):
    epss = {}
    with gzip.open(path, "rt") as f:
        lines = f.readlines()
    # line 0 is "#model_version:...,score_date:...", line 1 is the real header
    reader = csv.DictReader(lines[1:])
    for row in reader:
        epss[row["cve"].upper()] = (float(row["epss"]), float(row["percentile"]))
    return epss


def load_kev(path):
    kev = {}
    with open(path) as f:
        data = json.load(f)
    for v in data.get("vulnerabilities", []):
        kev[v["cveID"].upper()] = {
            "date_added": v.get("dateAdded"),
            "ransomware": v.get("knownRansomwareCampaignUse") == "Known",
        }
    return kev


def load_reachable(pairs):
    reachable = {}
    for target, path in pairs:
        with open(path) as f:
            reachable[target] = {line.strip() for line in f if line.strip()}
    return reachable


def load_asset_metadata(path):
    assets = {}
    with open(path) as f:
        for line in f:
            line = line.strip()
            if not line:
                continue
            name, criticality, role, zone = line.split(":")
            assets[name] = {"criticality": criticality, "role": role, "zone": zone}
    return assets


def extract_cve(finding):
    for v in finding.get("vulnerability_ids") or []:
        vid = (v.get("vulnerability_id") or "").upper()
        if vid.startswith("CVE-"):
            return vid
    return None


def extract_target(finding):
    # Trivy's scan "Target" ends up here, e.g. "dns01 (ubuntu 26.04)"
    fp = finding.get("file_path") or ""
    return fp.split(" ")[0] if fp else None


def apply_asset_metadata(dd_url, token, assets):
    products = dd_request(f"{dd_url}/api/v2/products/?limit=100", token)["results"]
    by_name = {p["name"]: p for p in products}
    for name, meta in assets.items():
        product = by_name.get(name)
        if not product:
            print(f"WARNING: no product named '{name}', skipping asset metadata", file=sys.stderr)
            continue
        dd_request(
            f"{dd_url}/api/v2/products/{product['id']}/", token, method="PATCH",
            data={"business_criticality": meta["criticality"], "tags": [meta["role"], meta["zone"]]},
        )
        for key in ("criticality", "role", "zone"):
            existing = dd_request(
                f"{dd_url}/api/v2/metadata/?product={product['id']}&name={key}", token,
            )["results"]
            if existing:
                # DojoMeta's clean() requires exactly one of
                # product/endpoint/finding/location on the *submitted*
                # fields, not the merged instance — a PATCH with only
                # {"value": ...} fails validation with "Metadata entries
                # need either a product, endpoint, location or a finding",
                # confirmed against the live API. Must resend the FK too.
                dd_request(f"{dd_url}/api/v2/metadata/{existing[0]['id']}/", token,
                           method="PATCH", data={"product": product["id"], "value": meta[key]})
            else:
                dd_request(f"{dd_url}/api/v2/metadata/", token, method="POST",
                           data={"product": product["id"], "name": key, "value": meta[key]})
        print(f"asset '{name}': criticality={meta['criticality']}, role={meta['role']}, zone={meta['zone']}",
              file=sys.stderr)
    return by_name


def enrich_findings(dd_url, token, product_by_name, epss, kev, reachable):
    total = epss_matched = kev_matched = ransomware_matched = 0
    reachable_count = not_reachable_count = 0

    for name in product_by_name:
        url = f"{dd_url}/api/v2/findings/?product_name={name}&limit=100"
        while url:
            page = dd_request(url, token)
            for finding in page["results"]:
                total += 1
                update = {}

                cve = extract_cve(finding)
                if cve and cve in epss:
                    score, pct = epss[cve]
                    update["epss_score"] = score
                    update["epss_percentile"] = pct
                    epss_matched += 1
                if cve and cve in kev:
                    update["known_exploited"] = True
                    update["kev_date"] = kev[cve]["date_added"]
                    kev_matched += 1
                    if kev[cve]["ransomware"]:
                        update["ransomware_used"] = True
                        ransomware_matched += 1

                target = extract_target(finding)
                if target and target in reachable:
                    is_reachable = finding.get("component_name") in reachable[target]
                    kept_tags = [t for t in (finding.get("tags") or [])
                                 if t not in ("reachable", "not-reachable")]
                    update["tags"] = [*kept_tags, "reachable" if is_reachable else "not-reachable"]
                    if is_reachable:
                        reachable_count += 1
                    else:
                        not_reachable_count += 1

                if update:
                    dd_request(f"{dd_url}/api/v2/findings/{finding['id']}/", token,
                               method="PATCH", data=update)

            url = page.get("next")

    print(
        f"done: {total} findings, {epss_matched} EPSS-matched, {kev_matched} KEV-matched, "
        f"{ransomware_matched} ransomware-flagged, {reachable_count} reachable, "
        f"{not_reachable_count} not-reachable",
        file=sys.stderr,
    )


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--dd-url", required=True)
    ap.add_argument("--dd-token", required=True)
    ap.add_argument("--epss-csv", required=True)
    ap.add_argument("--kev-json", required=True)
    ap.add_argument("--reachable", action="append", nargs=2, metavar=("TARGET", "FILE"), default=[])
    ap.add_argument("--asset-metadata-file", required=True)
    args = ap.parse_args()

    epss = load_epss(args.epss_csv)
    kev = load_kev(args.kev_json)
    reachable = load_reachable(args.reachable)
    assets = load_asset_metadata(args.asset_metadata_file)
    print(f"loaded {len(epss)} EPSS scores, {len(kev)} KEV entries, "
          f"reachability data for {len(reachable)} containers, "
          f"metadata for {len(assets)} assets", file=sys.stderr)

    product_by_name = apply_asset_metadata(args.dd_url, args.dd_token, assets)
    enrich_findings(args.dd_url, args.dd_token, product_by_name, epss, kev, reachable)


if __name__ == "__main__":
    main()
