#!/usr/bin/env python3
"""Pluggable LLM provider for 40-ai-review.py. Provider-agnostic by design —
the orchestrator only ever calls review_finding() and only relies on the
return contract below; which backend actually answers is chosen by the
AI_REVIEW_PROVIDER environment variable.

Default provider is "ollama" — the local LLM deployed in mgmt
(scripts/services/llm/), so no external API calls or per-token cost.
"anthropic" is also available (requires ANTHROPIC_API_KEY) if you'd rather
use a hosted model for higher-stakes review.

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

OLLAMA_MODEL = os.environ.get("OLLAMA_MODEL", "qwen2.5:7b")
OLLAMA_URL = os.environ.get("OLLAMA_URL", "https://127.0.0.1:11435")

REVIEW_SYSTEM_PROMPT = """You are a security analyst triaging vulnerability scan findings for a homelab/small-org CI-CD infrastructure. You will be given one finding at a time with full context: the CVE/secret detail, EPSS score, CISA KEV/ransomware status, a best-effort reachability signal, and the asset's business criticality/role/zone.

Reachability caveat: "reachable" means the package was loaded into a running process's memory at scan time — a coarse proxy, not proof of exploitability. "not-reachable" does NOT mean safe; it can just mean the binary wasn't running as a continuous process at that moment (e.g. a SUID on-demand tool). Never treat not-reachable alone as grounds for dismissal.

Respond with EXACTLY one JSON object, no other text:
{"disposition": "confirmed_risk"|"likely_false_positive"|"needs_more_info"|"likely_duplicate_noise", "confidence": "high"|"medium"|"low", "rationale": "<2-4 sentences a human reviewer can act on>"}

Be conservative: "likely_false_positive" or "likely_duplicate_noise" at "high" confidence should be reserved for cases with a clear, articulable mechanical reason (e.g. this is a known vendored test fixture, this file path is inside another package's own example/test data, this exact finding is a byte-for-byte duplicate of one already triaged elsewhere) — not just "this CVE seems unlikely to matter." When genuinely unsure, use "needs_more_info" rather than guessing.
"""

REQUIRED_KEYS = {"disposition", "confidence", "rationale"}


def _validate(result: dict) -> dict:
    if not REQUIRED_KEYS.issubset(result.keys()):
        msg = f"provider returned malformed result, missing keys: {REQUIRED_KEYS - result.keys()}"
        raise ValueError(msg)
    return result


def _review_finding_ollama(context: dict) -> dict:
    body = json.dumps({
        "model": OLLAMA_MODEL,
        "messages": [
            {"role": "system", "content": REVIEW_SYSTEM_PROMPT},
            {"role": "user", "content": json.dumps(context, indent=2)},
        ],
        "format": "json",
        "stream": False,
    }).encode()

    req = urllib.request.Request(
        f"{OLLAMA_URL}/api/chat", data=body,
        headers={"Content-Type": "application/json"}, method="POST",
    )
    # llm's nginx sidecar (scripts/services/llm/10-install.sh) uses a
    # bootstrap self-signed cert, same as DefectDojo/idp's own bootstrap
    # certs elsewhere in this repo — this traffic never leaves the mgmt
    # zone, so skipping verification here carries no real MITM exposure.
    ctx = ssl.create_default_context()
    ctx.check_hostname = False
    ctx.verify_mode = ssl.CERT_NONE
    # 900s, not a "generous-sounding" round number picked in the abstract —
    # measured directly on this deployment: a real review prompt against
    # qwen2.5:7b took ~310s even from a fully cooled start (see
    # docs/DEPLOYMENT.md's "Note on the local LLM"). The original 120s
    # timeout here caused every single review to fail with "timed out"
    # once run for real, not just the quick smoke-test prompts used while
    # building the orchestration.
    with urllib.request.urlopen(req, timeout=900, context=ctx) as resp:
        response = json.loads(resp.read())

    text = response["message"]["content"].strip()
    return _validate(json.loads(text))


def _review_finding_anthropic(context: dict) -> dict:
    api_key = os.environ.get("ANTHROPIC_API_KEY")
    if not api_key:
        msg = (
            "AI_REVIEW_PROVIDER=anthropic but ANTHROPIC_API_KEY is not set. "
            "Set it in the environment before running 40-ai-review.py."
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
    return _validate(json.loads(text))


def review_finding(context: dict) -> dict:
    """Dispatches to whichever provider AI_REVIEW_PROVIDER names (default:
    ollama, the local model). Swap in a different backend entirely by
    adding a new _review_finding_<name> function and a branch here — the
    orchestrator (40-ai-review.py) never needs to change.
    """
    provider = os.environ.get("AI_REVIEW_PROVIDER", "ollama")
    if provider == "ollama":
        return _review_finding_ollama(context)
    if provider == "anthropic":
        return _review_finding_anthropic(context)
    msg = f"unknown AI_REVIEW_PROVIDER: {provider!r} (expected 'ollama' or 'anthropic')"
    raise RuntimeError(msg)
