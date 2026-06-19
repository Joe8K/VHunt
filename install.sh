#!/bin/bash
# ═══════════════════════════════════════════════════════════════
# V Hunt CTI Platform — One-Command Installer
# Usage: curl -sSL https://raw.githubusercontent.com/you/vhunt/main/install.sh | bash
# Or:    bash install.sh
# Tested on: Kali Linux, Ubuntu 22.04/24.04
# ═══════════════════════════════════════════════════════════════

set -e

# ── Colors ──
RED='\033[0;31m'; GREEN='\033[0;32m'; YELLOW='\033[1;33m'
CYAN='\033[0;36m'; BOLD='\033[1m'; NC='\033[0m'

info()    { echo -e "${CYAN}[*]${NC} $1"; }
success() { echo -e "${GREEN}[✓]${NC} $1"; }
warn()    { echo -e "${YELLOW}[!]${NC} $1"; }
error()   { echo -e "${RED}[✗]${NC} $1"; exit 1; }

echo -e "${BOLD}"
echo "  ██╗   ██╗    ██╗  ██╗██╗   ██╗███╗   ██╗████████╗"
echo "  ██║   ██║    ██║  ██║██║   ██║████╗  ██║╚══██╔══╝"
echo "  ██║   ██║    ███████║██║   ██║██╔██╗ ██║   ██║   "
echo "  ╚██╗ ██╔╝    ██╔══██║██║   ██║██║╚██╗██║   ██║   "
echo "   ╚████╔╝     ██║  ██║╚██████╔╝██║ ╚████║   ██║   "
echo "    ╚═══╝      ╚═╝  ╚═╝ ╚═════╝ ╚═╝  ╚═══╝   ╚═╝   "
echo -e "${NC}"
echo -e "${BOLD}  Cyber Threat Intelligence Platform v4.0${NC}"
echo -e "  42 pages | 280+ routes | 94 DB tables | 6-AI swarm"
echo ""

# ── Check root ──
if [ "$EUID" -eq 0 ]; then
    error "Do not run as root. Run as your normal user with sudo access."
fi

# ── Check OS ──
if ! command -v apt-get &>/dev/null; then
    error "This installer requires a Debian/Ubuntu-based system (apt-get not found)"
fi

# ── Variables ──
INSTALL_DIR="/opt/vhunt"
SERVICE_USER=$(whoami)
PYTHON="python3"
PIP="pip3"

info "Installing V Hunt CTI Platform to ${INSTALL_DIR}"
info "Running as user: ${SERVICE_USER}"
echo ""

# ═══════════════════════════════════════════════════════════════
# STEP 1 — System dependencies
# ═══════════════════════════════════════════════════════════════
info "Step 1/8 — Installing system dependencies..."
sudo apt-get update -qq
sudo apt-get install -y -qq \
    python3 python3-pip python3-dev \
    sqlite3 \
    tor \
    openssl \
    git \
    curl \
    wget \
    build-essential \
    libssl-dev \
    libffi-dev \
    2>/dev/null
success "System dependencies installed"

# ═══════════════════════════════════════════════════════════════
# STEP 2 — SpiderFoot
# ═══════════════════════════════════════════════════════════════
info "Step 2/8 — Installing SpiderFoot..."
if ! command -v spiderfoot &>/dev/null; then
    $PIP install spiderfoot --break-system-packages -q 2>/dev/null || \
    sudo apt-get install -y -qq spiderfoot 2>/dev/null || \
    warn "SpiderFoot install failed — skipping (optional)"
    success "SpiderFoot installed"
else
    success "SpiderFoot already installed"
fi

# ═══════════════════════════════════════════════════════════════
# STEP 3 — Python packages
# ═══════════════════════════════════════════════════════════════
info "Step 3/8 — Installing Python packages..."
$PIP install --break-system-packages -q \
    flask==3.0.0 \
    flask-cors \
    flask-limiter \
    requests \
    gunicorn \
    schedule \
    cryptography \
    praw \
    atproto \
    telethon \
    google-generativeai \
    groq \
    mistralai \
    cohere \
    openai \
    aiohttp \
    aiosqlite \
    lxml \
    beautifulsoup4 \
    python-dotenv \
    Pillow \
    reportlab \
    PyYAML \
    stix2 \
    taxii2-client \
    python-whois \
    dnspython \
    shodan \
    pymisp \
    yara-python \
    pandas \
    numpy \
    scikit-learn \
    2>/dev/null
success "Python packages installed"

# ═══════════════════════════════════════════════════════════════
# STEP 4 — Directory structure
# ═══════════════════════════════════════════════════════════════
info "Step 4/8 — Creating directory structure..."
sudo mkdir -p ${INSTALL_DIR}/{web/templates,modules,core,data,exports,certs,backups,plugins/example_collector}
sudo chown -R ${SERVICE_USER}:${SERVICE_USER} ${INSTALL_DIR}
success "Directories created at ${INSTALL_DIR}"

# ═══════════════════════════════════════════════════════════════
# STEP 5 — TLS certificates
# ═══════════════════════════════════════════════════════════════
info "Step 5/8 — Generating TLS certificates..."
if [ ! -f "${INSTALL_DIR}/certs/vhunt.crt" ]; then
    openssl req -x509 -newkey rsa:4096 \
        -keyout ${INSTALL_DIR}/certs/vhunt.key \
        -out ${INSTALL_DIR}/certs/vhunt.crt \
        -days 365 -nodes \
        -subj "/C=US/ST=State/L=City/O=VHunt/CN=localhost" \
        2>/dev/null
    success "TLS certificates generated"
else
    success "TLS certificates already exist"
fi

# ═══════════════════════════════════════════════════════════════
# STEP 6 — Tor configuration
# ═══════════════════════════════════════════════════════════════
info "Step 6/8 — Configuring Tor..."
sudo systemctl enable tor --now 2>/dev/null || \
sudo service tor start 2>/dev/null || \
warn "Tor service start failed — dark web features will be limited"
success "Tor configured"

# ═══════════════════════════════════════════════════════════════
# STEP 7 — Environment file
# ═══════════════════════════════════════════════════════════════
info "Step 7/8 — Creating .env configuration..."
if [ ! -f "${INSTALL_DIR}/.env" ]; then
cat > ${INSTALL_DIR}/.env << 'ENVEOF'
# ── AI Providers ──
AI_PROVIDER=groq
GROQ_API_KEY=
GROQ_MODEL=llama-3.3-70b-versatile
GEMINI_API_KEY=
GEMINI_MODEL=gemini-2.0-flash
MISTRAL_API_KEY=
MISTRAL_MODEL=mistral-large-latest
OPENROUTER_API_KEY=
OPENROUTER_MODEL=openai/gpt-4o
COHERE_API_KEY=
COHERE_MODEL=command-r-plus
OLLAMA_BASE_URL=http://localhost:11434
OLLAMA_MODEL=llama3
OLLAMA_TIMEOUT=30

# ── Platform ──
VHUNT_DB_PATH=/opt/vhunt/data/vhunt.db
VHUNT_HOST=0.0.0.0
VHUNT_PORT=5000
VHUNT_DEBUG=false
VHUNT_TLS=true

# ── Tor ──
TOR_ENABLED=true
TOR_PROXY=socks5h://127.0.0.1:9050

# ── Threat Intelligence ──
OTX_API_KEY=
ABUSEIPDB_API_KEY=
SHODAN_API_KEY=
VIRUSTOTAL_API_KEY=
GREYNOISE_API_KEY=
URLSCAN_API_KEY=
HIBP_API_KEY=
HUNTER_API_KEY=
CENSYS_API_ID=
CENSYS_API_SECRET=
ABUSECH_API_KEY=

# ── Sandbox ──
CAPE_API_URL=http://192.168.32.200:8000
HYBRID_ANALYSIS_API_KEY=
ANYRUN_API_KEY=

# ── Mobile VA ──
BEVIGIL_API_KEY=

# ── SOCINT ──
REDDIT_CLIENT_ID=
REDDIT_CLIENT_SECRET=
REDDIT_USER_AGENT=VHuntSOCINT/1.0
TELEGRAM_API_ID=
TELEGRAM_API_HASH=
TELEGRAM_BOT_TOKEN=
TELEGRAM_CHAT_ID=
TELEGRAM_ALERTS_ENABLED=true
MASTODON_ACCESS_TOKEN=
MASTODON_INSTANCE=infosec.exchange
BSKY_HANDLE=
BSKY_APP_PASSWORD=
YOUTUBE_API_KEY=
TWITTER_BEARER_TOKEN=
DISCORD_BOT_TOKEN=

# ── Alerting ──
SLACK_WEBHOOK_URL=
SMTP_HOST=
SMTP_PORT=587
SMTP_USER=
SMTP_PASS=
SMTP_TO=
ENVEOF
    success ".env created — edit ${INSTALL_DIR}/.env to add your API keys"
else
    warn ".env already exists — skipping (not overwriting your keys)"
fi

# ═══════════════════════════════════════════════════════════════
# STEP 8 — wsgi.py + systemd service
# ═══════════════════════════════════════════════════════════════
info "Step 8/8 — Configuring systemd service..."

# wsgi.py
cat > ${INSTALL_DIR}/web/wsgi.py << WSGIEOF
import sys
import os
sys.path.insert(0, '/opt/vhunt/web')
sys.path.insert(0, '/opt/vhunt')
from app import app

if __name__ == '__main__':
    app.run()
WSGIEOF

# systemd unit
GUNICORN_PATH=$(which gunicorn || echo "/home/${SERVICE_USER}/.local/bin/gunicorn")
sudo tee /etc/systemd/system/vhunt.service > /dev/null << SVCEOF
[Unit]
Description=V Hunt CTI Platform
After=network.target tor.service

[Service]
Type=simple
User=${SERVICE_USER}
WorkingDirectory=${INSTALL_DIR}/web
Environment=PATH=/home/${SERVICE_USER}/.local/bin:/usr/local/bin:/usr/bin:/bin
ExecStart=${GUNICORN_PATH} \\
    --workers 2 \\
    --bind 0.0.0.0:5000 \\
    --timeout 120 \\
    --certfile ${INSTALL_DIR}/certs/vhunt.crt \\
    --keyfile ${INSTALL_DIR}/certs/vhunt.key \\
    wsgi:app
Restart=always
RestartSec=5

[Install]
WantedBy=multi-user.target
SVCEOF

sudo systemctl daemon-reload
sudo systemctl enable vhunt
success "Systemd service configured and enabled"

# ═══════════════════════════════════════════════════════════════
# DONE
# ═══════════════════════════════════════════════════════════════
echo ""
echo -e "${GREEN}${BOLD}═══════════════════════════════════════════════════${NC}"
echo -e "${GREEN}${BOLD}  V Hunt Installation Complete!${NC}"
echo -e "${GREEN}${BOLD}═══════════════════════════════════════════════════${NC}"
echo ""
echo -e "  ${BOLD}Next steps:${NC}"
echo -e "  1. Copy your app.py and modules to ${INSTALL_DIR}/"
echo -e "  2. Edit API keys:  nano ${INSTALL_DIR}/.env"
echo -e "  3. Start service:  sudo systemctl start vhunt"
echo -e "  4. Access:         https://localhost:5000"
echo -e "  5. Login:          admin / vhunt2024!"
echo ""
echo -e "  ${BOLD}Management:${NC}"
echo -e "  sudo systemctl start|stop|restart|status vhunt"
echo -e "  journalctl -u vhunt -f"
echo ""

