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
LLM_FQDN="llm.${DOMAIN}"
# Ollama itself has no TLS support at all — it only ever speaks plain HTTP.
# 11434 (Ollama's own bind) is now loopback-only; the port every other
# zone actually reaches is 11435, an nginx sidecar terminating TLS in
# front of it (same shape as vault/10-install.sh's SSO-redirect sidecar,
# minus the redirect page — pure TLS-terminating reverse proxy here).
LLM_URL="https://${LLM_ADDRESS}:11435"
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
#
# Bound to loopback only, not 0.0.0.0: Ollama has no TLS of its own, so
# every other zone reaches it through the nginx TLS sidecar below instead
# (port 11435) — binding Ollama itself to 0.0.0.0:11434 would leave a
# second, plaintext path to the exact same API reachable cross-zone,
# defeating the sidecar entirely.
log "installing ollama systemd service (loopback-only — nginx sidecar below is the real cross-zone entry point)"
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
Environment=OLLAMA_HOST=127.0.0.1:11434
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

log "installing nginx TLS-terminating sidecar in front of ollama"
incus exec "$LLM_CONTAINER" -- bash -c \
    'apt-get update -qq && DEBIAN_FRONTEND=noninteractive apt-get install -y nginx-core openssl'

if incus exec "$LLM_CONTAINER" -- test -f /etc/nginx/tls/llm.crt; then
    log "llm sidecar TLS cert already exists, skipping"
else
    log "generating self-signed TLS cert for llm's sidecar"
    incus exec "$LLM_CONTAINER" -- mkdir -p /etc/nginx/tls
    incus exec "$LLM_CONTAINER" -- openssl req -x509 -newkey rsa:4096 -nodes -days 3650 \
        -keyout /etc/nginx/tls/llm.key -out /etc/nginx/tls/llm.crt \
        -subj "/CN=${LLM_FQDN}" \
        -addext "subjectAltName=DNS:${LLM_FQDN},IP:${LLM_ADDRESS}"
    incus exec "$LLM_CONTAINER" -- chmod 640 /etc/nginx/tls/llm.key
fi

LLM_NGINX_CONF="$(mktemp)"
cat > "$LLM_NGINX_CONF" <<EOF
server {
    listen 11435 ssl;
    server_name ${LLM_FQDN};
    ssl_certificate /etc/nginx/tls/llm.crt;
    ssl_certificate_key /etc/nginx/tls/llm.key;
    ssl_protocols TLSv1.2 TLSv1.3;

    location / {
        proxy_pass http://127.0.0.1:11434;
        # Deliberately NOT \$http_host here, unlike every other proxy_pass
        # in this repo: Ollama has its own DNS-rebinding protection that
        # validates the Host header it receives against a trusted allowlist
        # (localhost/127.0.0.1 by default) and returns a bare 403 for
        # anything else — confirmed live, "llm.\${DOMAIN}" got rejected even
        # though this exact request reaches Ollama correctly otherwise.
        # Since Ollama is loopback-only on this same container regardless
        # (see the systemd unit above), rewriting the header it sees to
        # "localhost" satisfies its own check without weakening anything —
        # the actual access boundary is still nginx's TLS listener + the
        # mgmt-acl rule, not this header.
        proxy_set_header Host localhost;
        proxy_set_header X-Real-IP \$remote_addr;
        proxy_set_header X-Forwarded-For \$proxy_add_x_forwarded_for;
        proxy_set_header X-Forwarded-Proto \$scheme;
        proxy_buffering off;
        # the ai-review orchestrator's own client-side timeout is 900s
        # (see scanning/ai_review_provider.py's comment on why) — nginx's
        # own default proxy_read_timeout (60s) would kill a real review
        # call long before that ever fires.
        proxy_read_timeout 900;
    }
}
EOF
chmod 644 "$LLM_NGINX_CONF"
REMOTE_LLM_NGINX_CONF="$(incus exec "$LLM_CONTAINER" -- cat /etc/nginx/conf.d/llm-tls.conf 2>/dev/null || true)"
if [ "$REMOTE_LLM_NGINX_CONF" = "$(cat "$LLM_NGINX_CONF")" ]; then
    log "llm sidecar nginx config already in place, skipping reload"
else
    incus file push "$LLM_NGINX_CONF" "$LLM_CONTAINER/etc/nginx/conf.d/llm-tls.conf"
    incus exec "$LLM_CONTAINER" -- rm -f /etc/nginx/sites-enabled/default
    incus exec "$LLM_CONTAINER" -- nginx -t
    incus exec "$LLM_CONTAINER" -- systemctl enable --now nginx
    incus exec "$LLM_CONTAINER" -- systemctl reload nginx
fi
rm -f "$LLM_NGINX_CONF"

log "verifying the TLS sidecar actually proxies through to ollama"
incus exec "$LLM_CONTAINER" -- curl -skf -o /dev/null "https://127.0.0.1:11435/api/version"

log "done. Ollama API (via TLS sidecar): ${LLM_URL}  model: ${OLLAMA_MODEL}"
