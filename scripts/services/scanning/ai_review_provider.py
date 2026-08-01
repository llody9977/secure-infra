#!/usr/bin/env python3
"""Pluggable LLM provider for 40-ai-review.py. Provider-agnostic by design —
swap review_finding()'s implementation for whichever LLM API you want to
use (Anthropic, OpenAI, a local model, ...); the orchestrator only ever
calls this one function and only relies on the return contract below.

No credentials are wired up by default. Until ANTHROPIC_API_KEY (or your
own provider's equivalent) is set, review_finding() raises RuntimeError —
40-ai-review.py surfaces that clearly rather than silently no-op'ing or
fabricating a review.

Return contract (all keys required):
    {
        "disposition": one of "confirmed_risk" | "likely_false_positive" |
                       "needs_more_info" | "likely_duplicate_noise",
        "confidence": one of "high" | "medium" | "low",
        "rationale": str — human-readable explanation, this is what gets
                     written back to DefectDojo as a Note, so write it for
                     a human reviewer, not just as a log line.
    }
"""
import json
import os
import ssl
import urllib.request

ANTHROPIC_MODEL = "claude-sonnet-4-5"
ANTHROPIC_API_URL = "https://api.anthropic.com/v1/messages"

REVIEW_SYSTEM_PROMPT = """You are a security analyst triaging vulnerability scan findings for a homelab/small-org CI-CD infrastructure. You will be given one finding at a time with full context: the CVE/secret detail, EPSS score, CISA KEV/ransomware status, a best-effort reachability signal, and the asset's business criticality/role/zone.

Reachability caveat: "reachable" means the package was loaded into a running process's memory at scan time — a coarse proxy, not proof of exploitability. "not-reachable" does NOT mean safe; it can just mean the binary wasn't running as a continuous process at that moment (e.g. a SUID on-demand tool). Never treat not-reachable alone as grounds for dismissal.

Respond with EXACTLY one JSON object, no other text:
{"disposition": "confirmed_risk"|"likely_false_positive"|"needs_more_info"|"likely_duplicate_noise", "confidence": "high"|"medium"|"low", "rationale": "<2-4 sentences a human reviewer can act on>"}

Be conservative: "likely_false_positive" or "likely_duplicate_noise" at "high" confidence should be reserved for cases with a clear, articulable mechanical reason (e.g. this is a known vendored test fixture, this file path is inside another package's own example/test data, this exact finding is a byte-for-byte duplicate of one already triaged elsewhere) — not just "this CVE seems unlikely to matter." When genuinely unsure, use "needs_more_info" rather than guessing.
"""


def review_finding(context: dict) -> dict:
    """Default provider: Anthropic's Messages API. Requires ANTHROPIC_API_KEY
    in the environment. Replace this function's body entirely to use a
    different provider — the orchestrator doesn't care how the answer was
    produced, only that it matches the return contract documented above.
    """
    api_key = os.environ.get("ANTHROPIC_API_KEY")
    if not api_key:
        msg = (
            "No LLM provider configured: ANTHROPIC_API_KEY is not set. "
            "Set it in the environment before running 40-ai-review.py, or "
            "edit scripts/services/scanning/ai_review_provider.py's "
            "review_finding() to call a different provider."
        )
        raise RuntimeError(msg)

    user_content = json.dumps(context, indent=2)
    body = json.dumps({
        "model": ANTHROPIC_MODEL,
        "max_tokens": 512,
        "system": REVIEW_SYSTEM_PROMPT,
        "messages": [{"role": "user", "content": user_content}],
    }).encode()

    req = urllib.request.Request(
        ANTHROPIC_API_URL,
        data=body,
        headers={
            "x-api-key": api_key,
            "anthropic-version": "2023-06-01",
            "Content-Type": "application/json",
        },
        method="POST",
    )
    ctx = ssl.create_default_context()
    with urllib.request.urlopen(req, context=ctx, timeout=60) as resp:
        response = json.loads(resp.read())

    text = response["content"][0]["text"].strip()
    result = json.loads(text)

    required_keys = {"disposition", "confidence", "rationale"}
    if not required_keys.issubset(result.keys()):
        msg = f"provider returned malformed result, missing keys: {required_keys - result.keys()}"
        raise ValueError(msg)
    return result
