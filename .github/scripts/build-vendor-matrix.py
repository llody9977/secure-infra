#!/usr/bin/env python3
"""Parses config/vendor_images.env's VENDOR_IMAGES into a JSON matrix for
vendor-images-ghcr.yml. Mirrors import-and-promote-vendor-images.sh's own
parsing convention: service:image-name:upstream-ref, where upstream-ref
may itself contain a colon (e.g. "hashicorp/vault:2.0.3") -- split on
":" with maxsplit=2 so the third field is taken whole, not re-split."""
import json
import re
import sys

path = sys.argv[1] if len(sys.argv) > 1 else "config/vendor_images.env"
with open(path) as f:
    content = f.read()

match = re.search(r'VENDOR_IMAGES="(.*?)"', content, re.DOTALL)
if not match:
    print("VENDOR_IMAGES not found in " + path, file=sys.stderr)
    sys.exit(1)

entries = []
for line in match.group(1).splitlines():
    line = line.strip()
    if not line or line.startswith("#"):
        continue
    service, image_name, upstream_ref = line.split(":", 2)
    if service == "harbor":
        # Harbor's own component images are still listed here because
        # Harbor is still the live, running registry -- its own
        # upgrade-path retrofit (scripts/services/registry/10-install.sh)
        # still reads this file on every re-run. But Harbor is being
        # decommissioned outright, not migrated to run *from* GHCR, so
        # there is no consumer that will ever pull these from GHCR.
        # Skip them here rather than pruning the shared config file
        # (that happens later, once Harbor is actually gone -- see
        # docs/DEPLOYMENT.md's Harbor-decommission plan).
        continue
    tag = upstream_ref.rsplit(":", 1)[-1]
    entries.append({
        "service": service,
        "image-name": image_name,
        "upstream-ref": upstream_ref,
        "tag": tag,
    })

print(json.dumps({"include": entries}))
