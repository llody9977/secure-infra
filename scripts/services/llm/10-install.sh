#!/usr/bin/env bash
# Stands up a local LLM (Ollama, CPU inference) in mgmt: the model backing
# scripts/services/scanning/40-ai-review.sh's vulnerability triage, running
# entirely on this NUC — no external API calls, no per-token cost. This is
# the reason Incus/LXD was chosen over KVM/Proxmox back at the start of
# this project: leave enough of the NUC's own resources free to run
# something like this later, instead of a full hypervisor's overhead
# eating into it.
set -euo pipefail
exec </dev/null   # never block on stdin — some remote-exec transports don't inherit /dev/null reliably
cd "$(dirname "${BASH_SOURCE[0]}")"
source ../lib.sh
source ../../../config/common.env
source ../../../config/networks/zones.env
source ../../../config/dns/hosts.env
source ../../../config/llm.env

LLM_CONTAINER="llm"
LLM_ZONE="$(host_entry_for "$LLM_CONTAINER" | cut -d: -f1)"
LLM_ADDRESS="$(resolve_host_ip "$LLM_CONTAINER")"
LLM_URL="http://${LLM_ADDRESS}:11434"
OLLAMA_DOWNLOAD_URL="https://github.com/ollama/ollama/releases/download/v${OLLAMA_VERSION}/ollama-linux-amd64.tar.zst"

if container_exists "$LLM_CONTAINER"; then
    log "container '$LLM_CONTAINER' already exists, skipping create"
else
    log "creating container '$LLM_CONTAINER' on '$LLM_ZONE' at $LLM_ADDRESS"
    incus init "$IMAGE" "$LLM_CONTAINER" --network "$LLM_ZONE"
    incus config device set "$LLM_CONTAINER" eth0 ipv4.address="$LLM_ADDRESS"
    # CPU-only inference for a batch triage job, not interactive chat — sized
    # generously (this NUC has 91GB RAM / 22 threads total, mostly idle) but
    # deliberately bounded so it can't starve every other container sharing
    # this host.
    incus config set "$LLM_CONTAINER" limits.cpu 8
    incus config set "$LLM_CONTAINER" limits.memory 32GiB
    incus start "$LLM_CONTAINER"
fi

log "waiting for network inside $LLM_CONTAINER"
for _ in $(seq 1 30); do
    if incus exec "$LLM_CONTAINER" -- getent hosts archive.ubuntu.com >/dev/null 2>&1; then
        break
    fi
    sleep 2
done

if incus exec "$LLM_CONTAINER" -- test -x /usr/local/bin/ollama; then
    log "ollama binary already installed, skipping download"
else
    log "installing ollama ${OLLAMA_VERSION} (pinned release, checksum-verified)"
    incus exec "$LLM_CONTAINER" -- bash -c "
        set -e
        apt-get update -qq
        DEBIAN_FRONTEND=noninteractive apt-get install -y zstd >/dev/null
        curl -fsSL '${OLLAMA_DOWNLOAD_URL}' -o /tmp/ollama.tar.zst
        echo '${OLLAMA_SHA256}  /tmp/ollama.tar.zst' | sha256sum -c -
        tar --zstd -xf /tmp/ollama.tar.zst -C /usr/local
        rm -f /tmp/ollama.tar.zst
    "
    incus exec "$LLM_CONTAINER" -- ollama --version
fi

log "creating ollama user + data directory"
incus exec "$LLM_CONTAINER" -- bash -c '
    id ollama >/dev/null 2>&1 || useradd --system --no-create-home --shell /usr/sbin/nologin ollama
    mkdir -p /var/lib/ollama
    chown -R ollama:ollama /var/lib/ollama
'

# HOME=/var/lib/ollama is required, not cosmetic: ollama unconditionally
# writes its config/id_ed25519 key under $HOME/.ollama/ on first start, and
# the ollama system user has no home directory (--no-create-home) — without
# this, it tries to mkdir /home/ollama, fails with permission denied, and
# crash-loops forever. Confirmed by reading the actual failure in
# journalctl rather than assuming.
log "installing ollama systemd service (bound to all interfaces, not just loopback)"
SERVICE_FILE="$(mktemp)"
cat > "$SERVICE_FILE" <<'EOF'
[Unit]
Description=Ollama local LLM server
After=network-online.target
Wants=network-online.target

[Service]
User=ollama
Group=ollama
Environment=HOME=/var/lib/ollama
Environment=OLLAMA_HOST=0.0.0.0:11434
Environment=OLLAMA_MODELS=/var/lib/ollama/models
ExecStart=/usr/local/bin/ollama serve
Restart=on-failure
RestartSec=5

[Install]
WantedBy=multi-user.target
EOF
incus file push "$SERVICE_FILE" "$LLM_CONTAINER/etc/systemd/system/ollama.service"
rm -f "$SERVICE_FILE"
incus exec "$LLM_CONTAINER" -- systemctl daemon-reload
incus exec "$LLM_CONTAINER" -- systemctl enable ollama
incus exec "$LLM_CONTAINER" -- systemctl restart ollama

log "waiting for ollama API to respond"
for _ in $(seq 1 30); do
    if incus exec "$LLM_CONTAINER" -- curl -sf -o /dev/null "http://127.0.0.1:11434/api/version"; then
        break
    fi
    sleep 2
done

log "checking whether ${OLLAMA_MODEL} is already pulled"
if incus exec "$LLM_CONTAINER" -- ollama list | grep -q "^${OLLAMA_MODEL}"; then
    log "${OLLAMA_MODEL} already pulled, skipping"
else
    log "pulling ${OLLAMA_MODEL} (this takes a while the first time)"
    incus exec "$LLM_CONTAINER" -- ollama pull "$OLLAMA_MODEL"
fi

log "verifying the model actually answers a real prompt"
incus exec "$LLM_CONTAINER" -- curl -sf "http://127.0.0.1:11434/api/generate" \
    -d "{\"model\": \"${OLLAMA_MODEL}\", \"prompt\": \"Reply with exactly the word: ready\", \"stream\": false}" \
    | python3 -c "import json,sys; print(json.load(sys.stdin)['response'])"

log "done. Ollama API: ${LLM_URL}  model: ${OLLAMA_MODEL}"
