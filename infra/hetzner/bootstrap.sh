#!/usr/bin/env bash
# ═══════════════════════════════════════════════════════════════════════════════
# Shadow313 NEXUS — Hetzner VPS Bootstrap Script
# Run as root on a fresh Ubuntu 24.04 Hetzner CX22 server
#
# Usage:
#   curl -fsSL https://raw.githubusercontent.com/piyyy314/Shadow313-Nexus/master/infra/hetzner/bootstrap.sh | bash
#   OR: bash bootstrap.sh
#
# What this does:
#   1. System hardening (UFW, fail2ban, SSH hardening)
#   2. Docker + Docker Compose
#   3. WireGuard VPN server
#   4. Nginx + Certbot (Let's Encrypt SSL)
#   5. Shadow313 NEXUS stack (API + Telegram bot + PostgreSQL)
#   6. Suricata IDS
#   7. Automatic security updates
# ═══════════════════════════════════════════════════════════════════════════════

set -euo pipefail

# ── Colors ────────────────────────────────────────────────────────────────────
RED='\033[0;31m'; GREEN='\033[0;32m'; AMBER='\033[0;33m'
CYAN='\033[0;36m'; BOLD='\033[1m'; RESET='\033[0m'

log()  { echo -e "${GREEN}[✅]${RESET} $*"; }
warn() { echo -e "${AMBER}[⚠️ ]${RESET} $*"; }
err()  { echo -e "${RED}[❌]${RESET} $*"; exit 1; }
info() { echo -e "${CYAN}[ℹ️ ]${RESET} $*"; }
hdr()  { echo -e "\n${BOLD}${CYAN}══ $* ══${RESET}"; }

# ── Detect server IP ──────────────────────────────────────────────────────────
SERVER_IP=$(curl -fsS --max-time 5 https://api.ipify.org 2>/dev/null || true)
SERVER_IP=${SERVER_IP:-$(hostname -I | awk '{print $1}')}
[[ -n "$SERVER_IP" ]] || err "Unable to determine the server IP address"
HOSTNAME="shadow313-nexus-vps"

echo -e "${BOLD}"
cat << 'BANNER'
  ███████╗██╗  ██╗ █████╗ ██████╗  ██████╗ ██╗██████╗
  ██╔════╝██║  ██║██╔══██╗██╔══██╗██╔═══██╗██║╚════██╗
  ███████╗███████║███████║██║  ██║██║   ██║██║  ▄███╔╝
  ╚════██║██╔══██║██╔══██║██║  ██║██║   ██║██║ ▄██╔╝
  ███████║██║  ██║██║  ██║██████╔╝╚██████╔╝██║ ██████╗
  ╚══════╝╚═╝  ╚═╝╚═╝  ╚═╝╚═════╝  ╚═════╝ ╚═╝╚═════╝
  NEXUS v4.0.0 — Hetzner VPS Bootstrap
  Post-Quantum Security Intelligence Platform
BANNER
echo -e "${RESET}"

info "Server IP: ${SERVER_IP}"
info "Starting bootstrap — this takes ~5 minutes"
echo ""

# ── Check root ────────────────────────────────────────────────────────────────
[[ $EUID -ne 0 ]] && err "Run as root: sudo bash bootstrap.sh"

# ── PHASE 1: System Update ────────────────────────────────────────────────────
hdr "PHASE 1: System Update"
export DEBIAN_FRONTEND=noninteractive
apt-get update -qq
apt-get upgrade -y -qq
apt-get install -y -qq \
    curl wget git unzip jq \
    ufw fail2ban \
    wireguard wireguard-tools \
    nginx certbot python3-certbot-nginx \
    suricata \
    htop net-tools dnsutils \
    apt-transport-https ca-certificates gnupg lsb-release \
    unattended-upgrades
log "System packages installed"

# ── PHASE 2: Docker ───────────────────────────────────────────────────────────
hdr "PHASE 2: Docker"
if ! command -v docker &>/dev/null; then
    curl -fsSL https://download.docker.com/linux/ubuntu/gpg | gpg --dearmor -o /usr/share/keyrings/docker-archive-keyring.gpg
    echo "deb [arch=$(dpkg --print-architecture) signed-by=/usr/share/keyrings/docker-archive-keyring.gpg] https://download.docker.com/linux/ubuntu $(lsb_release -cs) stable" > /etc/apt/sources.list.d/docker.list
    apt-get update -qq
    apt-get install -y -qq docker-ce docker-ce-cli containerd.io docker-compose-plugin
fi
systemctl enable docker
systemctl start docker
log "Docker $(docker --version | cut -d' ' -f3 | tr -d ',') installed"

# ── PHASE 3: SSH Hardening ────────────────────────────────────────────────────
hdr "PHASE 3: SSH Hardening"
SSH_USER="${SUDO_USER:-root}"
SSH_HOME=$(getent passwd "$SSH_USER" | cut -d: -f6)
if [[ ! -s "${SSH_HOME:-/root}/.ssh/authorized_keys" && ! -s /root/.ssh/authorized_keys ]]; then
    err "No SSH authorized_keys file found for root or $SSH_USER; refusing to disable password authentication"
fi
cp /etc/ssh/sshd_config /etc/ssh/sshd_config.bak
cat > /etc/ssh/sshd_config.d/shadow313-hardening.conf << 'SSHEOF'
# Shadow313 SSH Hardening
PermitRootLogin prohibit-password
PasswordAuthentication no
PubkeyAuthentication yes
AuthorizedKeysFile .ssh/authorized_keys
X11Forwarding no
AllowTcpForwarding no
MaxAuthTries 3
LoginGraceTime 30
ClientAliveInterval 300
ClientAliveCountMax 2
Protocol 2
SSHEOF
sshd -t
systemctl reload sshd
log "SSH hardened (key-only auth, no passwords)"

# ── PHASE 4: Firewall ─────────────────────────────────────────────────────────
hdr "PHASE 4: UFW Firewall"
ufw --force reset
ufw default deny incoming
ufw default allow outgoing
ufw allow 22/tcp    comment "SSH"
ufw allow 80/tcp    comment "HTTP"
ufw allow 443/tcp   comment "HTTPS"
ufw allow 51820/udp comment "WireGuard VPN"
ufw --force enable
log "Firewall configured (22/tcp, 80/tcp, 443/tcp, 51820/udp)"

# ── PHASE 5: fail2ban ─────────────────────────────────────────────────────────
hdr "PHASE 5: fail2ban"
cat > /etc/fail2ban/jail.local << 'F2BEOF'
[DEFAULT]
bantime  = 3600
findtime = 600
maxretry = 5
backend  = systemd

[sshd]
enabled  = true
port     = ssh
logpath  = %(sshd_log)s
maxretry = 3
bantime  = 86400

[nginx-http-auth]
enabled  = true

[nginx-limit-req]
enabled  = true
F2BEOF
systemctl enable fail2ban
systemctl restart fail2ban
log "fail2ban configured (SSH: 3 attempts → 24h ban)"

# ── PHASE 6: WireGuard VPN ────────────────────────────────────────────────────
hdr "PHASE 6: WireGuard VPN Server"
mkdir -p /etc/wireguard
chmod 700 /etc/wireguard

# Generate server keys
wg genkey | tee /etc/wireguard/server_private.key | wg pubkey > /etc/wireguard/server_public.key
chmod 600 /etc/wireguard/server_private.key

SERVER_PRIVATE=$(cat /etc/wireguard/server_private.key)
SERVER_PUBLIC=$(cat /etc/wireguard/server_public.key)

# Detect primary network interface
PRIMARY_IF=$(ip route | grep default | awk '{print $5}' | head -1)

cat > /etc/wireguard/wg0.conf << WGEOF
[Interface]
Address    = 10.8.0.1/24
ListenPort = 51820
PrivateKey = ${SERVER_PRIVATE}
PostUp     = iptables -t nat -I POSTROUTING -o ${PRIMARY_IF} -j MASQUERADE; iptables -I FORWARD -i wg0 -j ACCEPT; iptables -I FORWARD -o wg0 -j ACCEPT
PreDown    = iptables -t nat -D POSTROUTING -o ${PRIMARY_IF} -j MASQUERADE; iptables -D FORWARD -i wg0 -j ACCEPT; iptables -D FORWARD -o wg0 -j ACCEPT

# ── Add your laptop as a peer ──────────────────────────────────────────────
# Run on your laptop:
#   wg genkey | Out-File wg-private.key
#   Get-Content wg-private.key | wg pubkey | Out-File wg-public.key
# Then add below:
# [Peer]
# PublicKey  = YOUR_LAPTOP_PUBLIC_KEY
# AllowedIPs = 10.8.0.2/32
WGEOF

chmod 600 /etc/wireguard/wg0.conf
unset SERVER_PRIVATE

# Enable IP forwarding
echo "net.ipv4.ip_forward=1" >> /etc/sysctl.conf
echo "net.ipv6.conf.all.forwarding=1" >> /etc/sysctl.conf
sysctl -p -q

systemctl enable wg-quick@wg0
systemctl start wg-quick@wg0
log "WireGuard server running on UDP:51820"
info "Server public key: ${SERVER_PUBLIC}"

# ── PHASE 7: Clone Shadow313 ──────────────────────────────────────────────────
hdr "PHASE 7: Shadow313 NEXUS"
mkdir -p /opt/shadow313
if [[ ! -d /opt/shadow313/.git ]]; then
    git clone https://github.com/piyyy314/Shadow313-Nexus.git /opt/shadow313
else
    cd /opt/shadow313 && git pull origin master
fi
cd /opt/shadow313

# Generate secrets
API_KEY=$(openssl rand -hex 32)
JWT_SECRET=$(openssl rand -hex 32)
DB_PASSWORD=$(openssl rand -hex 32)

# Protect an existing environment file before truncating it; reject symlinks.
if [[ -L /opt/shadow313/.env ]]; then
    err "/opt/shadow313/.env must not be a symlink"
fi
if [[ -e /opt/shadow313/.env ]]; then
    chmod 600 /opt/shadow313/.env
fi

# Create new environment files with restrictive permissions from the first write.
(
  umask 077
  cat > /opt/shadow313/.env << ENVEOF
# Shadow313 NEXUS — Production Environment
# Generated: $(date -u +%Y-%m-%dT%H:%M:%SZ)
# Server: ${SERVER_IP}

SHADOW313_ENV=production
SHADOW313_API_KEY=${API_KEY}
SHADOW313_JWT_SECRET=${JWT_SECRET}
SHADOW313_AI_BACKEND=disabled
SHADOW313_CORS_ORIGINS=https://shadow313.dev,https://shadow313.com

# Database
POSTGRES_DB=shadow313
POSTGRES_USER=shadow313
POSTGRES_PASSWORD=${DB_PASSWORD}
DATABASE_URL=postgresql://shadow313:${DB_PASSWORD}@postgresql:5432/shadow313

# Telegram (fill in after creating bot)
TELEGRAM_BOT_TOKEN=
TELEGRAM_CHAT_ID=
TELEGRAM_MIN_SEVERITY=HIGH

# Nginx
DOMAIN=shadow313.dev
ENVEOF
)
chmod 600 /opt/shadow313/.env
unset API_KEY JWT_SECRET DB_PASSWORD
log "Shadow313 repo cloned + .env generated"

# ── PHASE 8: PostgreSQL ───────────────────────────────────────────────────────
hdr "PHASE 8: PostgreSQL"
info "PostgreSQL will run as a persistent, health-checked container in Phase 10"

# ── PHASE 9: Nginx ────────────────────────────────────────────────────────────
hdr "PHASE 9: Nginx Reverse Proxy"
cat > /etc/nginx/conf.d/shadow313-rate-limit.conf << 'LIMITEOF'
limit_req_zone $binary_remote_addr zone=api:10m rate=60r/m;
LIMITEOF

cat > /etc/nginx/sites-available/shadow313 << 'NGINXEOF'
# Shadow313 NEXUS — API reverse proxy.
# TLS is added by Certbot after api.shadow313.dev resolves to this host.
server {
    listen 80;
    server_name api.shadow313.dev;

    client_max_body_size 2m;

    location /api/ {
        limit_req zone=api burst=20 nodelay;
        proxy_pass http://127.0.0.1:8313;
        proxy_http_version 1.1;
        proxy_set_header Host $host;
        proxy_set_header X-Real-IP $remote_addr;
        proxy_set_header X-Forwarded-For $proxy_add_x_forwarded_for;
        proxy_set_header X-Forwarded-Proto $scheme;
        proxy_read_timeout 60s;
    }

    location = /health {
        proxy_pass http://127.0.0.1:8313/health;
        proxy_set_header Host $host;
    }
}
NGINXEOF

ln -sf /etc/nginx/sites-available/shadow313 /etc/nginx/sites-enabled/shadow313
rm -f /etc/nginx/sites-enabled/default
nginx -t
systemctl reload nginx
log "Nginx configured for the API on 127.0.0.1:8313 (HTTP pending Certbot)"

# ── PHASE 10: Docker Stack ────────────────────────────────────────────────────
hdr "PHASE 10: Shadow313 Docker Stack"
cd /opt/shadow313

# Validate and start only the small API + PostgreSQL stack.
# Ollama, Open WebUI, and the Telegram bot are intentionally excluded on CX22.
docker compose --file infra/hetzner/docker-compose.yml config --quiet
docker compose --file infra/hetzner/docker-compose.yml up -d --build

API_HEALTH="starting"
for attempt in $(seq 1 30); do
    API_HEALTH=$(docker inspect --format '{{.State.Health.Status}}' shadow313-api 2>/dev/null || true)
    [[ "$API_HEALTH" == "healthy" ]] && break
    [[ "$API_HEALTH" == "unhealthy" ]] && err "Shadow313 API container is unhealthy; inspect docker compose logs"
    sleep 2
done
[[ "$API_HEALTH" == "healthy" ]] || err "Shadow313 API did not become healthy within 60 seconds"

DB_HEALTH=$(docker inspect --format '{{.State.Health.Status}}' shadow313-postgresql 2>/dev/null || true)
[[ "$DB_HEALTH" == "healthy" ]] || err "PostgreSQL container is not healthy"
log "Shadow313 API and PostgreSQL containers are healthy"

# ── PHASE 11: Suricata IDS ────────────────────────────────────────────────────
hdr "PHASE 11: Suricata IDS"
suricata-update 2>/dev/null || true
systemctl enable suricata
systemctl start suricata 2>/dev/null || warn "Suricata start failed — check config"
log "Suricata IDS configured"

# ── PHASE 12: Automatic Security Updates ─────────────────────────────────────
hdr "PHASE 12: Automatic Security Updates"
cat > /etc/apt/apt.conf.d/50unattended-upgrades << 'AUTOEOF'
Unattended-Upgrade::Allowed-Origins {
    "${distro_id}:${distro_codename}-security";
};
Unattended-Upgrade::AutoFixInterruptedDpkg "true";
Unattended-Upgrade::MinimalSteps "true";
Unattended-Upgrade::Remove-Unused-Dependencies "true";
Unattended-Upgrade::Automatic-Reboot "false";
AUTOEOF
systemctl enable unattended-upgrades
log "Automatic security updates enabled"

# ── PHASE 13: Monitoring Script ───────────────────────────────────────────────
hdr "PHASE 13: Health Monitor"
cat > /usr/local/bin/shadow313-status << 'STATUSEOF'
#!/bin/bash
echo "═══════════════════════════════════════════"
echo "  Shadow313 NEXUS — VPS Status"
echo "  $(date -u +%Y-%m-%dT%H:%M:%SZ)"
echo "═══════════════════════════════════════════"
echo ""
echo "🐳 Docker containers:"
docker ps --format "  {{.Names}} | {{.Status}}" 2>/dev/null || echo "  Docker not running"
echo ""
echo "🔐 WireGuard:"
wg show 2>/dev/null || echo "  WireGuard not running"
echo ""
echo "🌐 Nginx:"
systemctl is-active nginx && echo "  ✅ Running" || echo "  ❌ Not running"
echo ""
echo "🛡️  fail2ban:"
fail2ban-client status sshd 2>/dev/null | grep "Currently banned" || echo "  No bans"
echo ""
echo "💾 Disk:"
df -h / | tail -1 | awk '{print "  Used: "$3" / "$2" ("$5")"}'
echo ""
echo "🧠 Memory:"
free -h | grep Mem | awk '{print "  Used: "$3" / "$2}'
STATUSEOF
chmod +x /usr/local/bin/shadow313-status
log "Status script: run 'shadow313-status' anytime"

# ── PHASE 14: Deployment Governance ───────────────────────────────────────────
hdr "PHASE 14: Deployment Governance"
info "Automatic git pulls and container updates are disabled; production releases must pass the repository CI/CD gates"

# ── FINAL SUMMARY ─────────────────────────────────────────────────────────────
echo ""
echo -e "${BOLD}${GREEN}╔══════════════════════════════════════════════════════════╗${RESET}"
echo -e "${BOLD}${GREEN}║   Shadow313 NEXUS VPS Bootstrap COMPLETE ✅              ║${RESET}"
echo -e "${BOLD}${GREEN}╚══════════════════════════════════════════════════════════╝${RESET}"
echo ""
echo -e "${BOLD}Server IP:${RESET}        ${SERVER_IP}"
echo -e "${BOLD}WireGuard key:${RESET}    ${SERVER_PUBLIC}"
echo -e "${BOLD}Application credentials:${RESET} generated and stored in /opt/shadow313/.env (root-only mode 0600; values not printed)"
echo ""
echo -e "${AMBER}⚠️  Copy credentials to your password manager from a secure local root session. They are intentionally not echoed to terminal or logs.${RESET}"
echo ""
echo -e "${BOLD}Verified service state:${RESET}"
echo "  Docker stack:"
docker compose --file infra/hetzner/docker-compose.yml ps
echo "  Nginx: $(systemctl is-active nginx)"
echo "  fail2ban: $(systemctl is-active fail2ban)"
echo "  WireGuard: $(systemctl is-active wg-quick@wg0)"
if systemctl is-active --quiet suricata; then
    echo "  Suricata: active"
else
    warn "Suricata is not active; review its configuration before relying on IDS coverage"
fi
echo "  Automatic security updates: $(systemctl is-active unattended-upgrades)"
echo "  TLS: pending DNS cutover and Certbot issuance for api.shadow313.dev"
echo ""
echo -e "${BOLD}Next steps:${RESET}"
echo "  1. Add your laptop as WireGuard peer:"
echo "     wg set wg0 peer YOUR_LAPTOP_PUBLIC_KEY allowed-ips 10.8.0.2/32"
echo "     wg-quick save wg0"
echo ""
echo "  2. Get SSL certificate:"
echo "     certbot --nginx -d api.shadow313.dev --non-interactive --agree-tos -m pitty313@proton.me"
echo ""
echo "  3. Add Telegram token to .env:"
echo "     nano /opt/shadow313/.env"
echo "     # Set TELEGRAM_BOT_TOKEN and TELEGRAM_CHAT_ID"
echo "     docker compose --profile telegram up -d telegram-bot"
echo ""
echo "  4. Check status anytime:"
echo "     shadow313-status"
echo ""
echo -e "${GREEN}shadow313.dev is ready to launch 🚀${RESET}"
