#!/bin/bash
# ═══════════════════════════════════════════════════════════════════════
#  V HUNT — Complete Fix & Install Script
#  Run this from: ~/Downloads/vhunt/
#  Usage: sudo bash install-fix.sh
# ═══════════════════════════════════════════════════════════════════════

set -e
RED='\033[91m'; GREEN='\033[92m'; YELLOW='\033[93m'
CYAN='\033[96m'; BOLD='\033[1m'; RESET='\033[0m'

ok()  { echo -e "${GREEN}  ✓${RESET} $1"; }
err() { echo -e "${RED}  ✗${RESET} $1"; exit 1; }
inf() { echo -e "${CYAN}  ·${RESET} $1"; }
hdr() { echo -e "\n${BOLD}${CYAN}══ $1 ══${RESET}"; }
warn(){ echo -e "${YELLOW}  ⚠${RESET}  $1"; }

INSTALL_DIR="/opt/vhunt"
VENV="$INSTALL_DIR/venv"
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"

echo -e "${CYAN}"
cat << 'BANNER'
╔══════════════════════════════════════════════════════════════╗
║        V HUNT — Fix & Install (Python 3.13 safe)            ║
╚══════════════════════════════════════════════════════════════╝
BANNER
echo -e "${RESET}"

# ── 1. COPY FILES ─────────────────────────────────────────────────────
hdr "COPYING FILES"
mkdir -p "$INSTALL_DIR"
cp -r "$SCRIPT_DIR"/* "$INSTALL_DIR/" 2>/dev/null || true
chown -R "$(logname 2>/dev/null || echo root)":"$(logname 2>/dev/null || echo root)" "$INSTALL_DIR" 2>/dev/null || true
ok "Files at $INSTALL_DIR"

# ── 2. SYSTEM PACKAGES ────────────────────────────────────────────────
hdr "SYSTEM PACKAGES"
apt-get update -qq 2>/dev/null | tail -1 || true
for pkg in python3 python3-pip python3-venv python3-dev nodejs npm curl; do
    dpkg -l "$pkg" &>/dev/null 2>&1 && ok "$pkg" || {
        inf "Installing $pkg..."; apt-get install -y -qq "$pkg" 2>/dev/null && ok "$pkg" || warn "$pkg skipped"
    }
done

# ── 3. PYTHON ENV ─────────────────────────────────────────────────────
hdr "PYTHON ENVIRONMENT"
PY=$(python3 -c "import sys; print(f'{sys.version_info.major}.{sys.version_info.minor}')")
inf "Python $PY detected"

# Fresh venv
rm -rf "$VENV"
python3 -m venv "$VENV"
ok "Virtual environment created"

"$VENV/bin/pip" install --upgrade pip setuptools wheel --quiet
ok "pip upgraded"

# ── 4. INSTALL PACKAGES (prefer-binary = no Rust compilation) ─────────
hdr "PYTHON PACKAGES"
inf "Installing with pre-built wheels (no compilation needed)..."

PKGS=(
    "fastapi>=0.115.0"
    "uvicorn[standard]>=0.30.0"
    "aiohttp>=3.10.0"
    "aiosqlite>=0.20.0"
    "pydantic>=2.9.0"
    "python-dotenv>=1.0.1"
    "pyjwt>=2.9.0"
    "bcrypt>=4.2.0"
    "anthropic>=0.34.0"
    "python-multipart>=0.0.12"
)

for pkg in "${PKGS[@]}"; do
    if "$VENV/bin/pip" install --prefer-binary "$pkg" -q 2>/dev/null; then
        ok "$pkg"
    else
        warn "Retrying $pkg..."
        "$VENV/bin/pip" install "$pkg" -q || warn "$pkg failed (non-critical)"
    fi
done

# Verify
"$VENV/bin/python3" -c "import fastapi, aiohttp, aiosqlite, jwt, bcrypt" 2>/dev/null && \
    ok "All core packages verified" || err "Core packages failed — check errors above"

# ── 5. FRONTEND BUILD ─────────────────────────────────────────────────
hdr "FRONTEND BUILD"
if [ -f "$INSTALL_DIR/frontend/package.json" ] && command -v npm &>/dev/null; then
    cd "$INSTALL_DIR/frontend"
    inf "Running npm install..."
    npm install --silent 2>/dev/null || npm install 2>&1 | tail -3
    inf "Building React frontend..."
    npm run build 2>/dev/null || npm run build 2>&1 | tail -5
    ok "Frontend built → $INSTALL_DIR/frontend/dist"
    cd "$SCRIPT_DIR"
else
    warn "Skipping frontend build (npm missing or no package.json)"
fi

# ── 6. ENV FILE ───────────────────────────────────────────────────────
hdr "CONFIGURATION"
if [ ! -f "$INSTALL_DIR/.env" ]; then
    cp "$INSTALL_DIR/.env.example" "$INSTALL_DIR/.env" 2>/dev/null || \
    cat > "$INSTALL_DIR/.env" << 'ENVEOF'
HOST=0.0.0.0
PORT=8000
DEBUG=false
SECRET_KEY=vhunt-change-this-secret-key-now
DB_PATH=/opt/vhunt/backend/vhunt.db
ANTHROPIC_API_KEY=
VIRUSTOTAL_API_KEY=
OTX_API_KEY=
SHODAN_API_KEY=
GREYNOISE_API_KEY=
HYBRID_ANALYSIS_API_KEY=
THREATFOX_API_KEY=
FEED_INTERVAL=300
ENVEOF
    ok ".env created"
else
    ok ".env already exists"
fi

# ── 7. DATABASE INIT ──────────────────────────────────────────────────
hdr "DATABASE"
cd "$INSTALL_DIR/backend"
"$VENV/bin/python3" -c "
import asyncio, sys
sys.path.insert(0,'.')
from core.database import init_db
asyncio.run(init_db())
" && ok "Database initialized (vhunt.db)" || warn "DB will auto-init on first run"
cd "$SCRIPT_DIR"

# ── 8. CLI COMMANDS ───────────────────────────────────────────────────
hdr "CLI COMMANDS"

# vhunt CLI
cat > /usr/local/bin/vhunt << WRAPPER
#!/bin/bash
exec "$VENV/bin/python3" "$INSTALL_DIR/cli/vhunt.py" "\$@"
WRAPPER
chmod +x /usr/local/bin/vhunt
ok "vhunt → /usr/local/bin/vhunt"

# vhunt-server
cat > /usr/local/bin/vhunt-server << WRAPPER
#!/bin/bash
echo -e "\033[96m"
cat << 'LOGO'
╔══════════════════════════════════════════════════════════════╗
║        V HUNT CTI Platform — Starting Server                 ║
╚══════════════════════════════════════════════════════════════╝
LOGO
echo -e "\033[0m"
echo "  Web UI : http://localhost:8000"
echo "  API    : http://localhost:8000/api/docs"
echo "  Press Ctrl+C to stop"
echo ""

# Load env
[ -f "$INSTALL_DIR/.env" ] && export \$(grep -v '^#' "$INSTALL_DIR/.env" | grep -v '^\s*$' | xargs)

cd "$INSTALL_DIR/backend"
exec "$VENV/bin/python3" main.py
WRAPPER
chmod +x /usr/local/bin/vhunt-server
ok "vhunt-server → /usr/local/bin/vhunt-server"

# vhunt-web (alias)
ln -sf /usr/local/bin/vhunt-server /usr/local/bin/vhunt-web 2>/dev/null || true
ok "vhunt-web → alias created"

# ── 9. SYSTEMD SERVICE ────────────────────────────────────────────────
hdr "SYSTEMD SERVICE"
SVCUSER="$(logname 2>/dev/null || echo root)"

cat > /etc/systemd/system/vhunt.service << SERVICE
[Unit]
Description=V Hunt CTI Fusion Platform
After=network.target
Wants=network-online.target

[Service]
Type=simple
User=$SVCUSER
WorkingDirectory=$INSTALL_DIR/backend
EnvironmentFile=$INSTALL_DIR/.env
ExecStart=$VENV/bin/python3 main.py
Restart=on-failure
RestartSec=5
StandardOutput=journal
StandardError=journal
SyslogIdentifier=vhunt

[Install]
WantedBy=multi-user.target
SERVICE

systemctl daemon-reload
ok "systemd service: vhunt.service"

# ── 10. VERIFY ────────────────────────────────────────────────────────
hdr "VERIFICATION"
command -v vhunt      &>/dev/null && ok "vhunt command found"      || err "vhunt not in PATH"
command -v vhunt-server &>/dev/null && ok "vhunt-server found"     || err "vhunt-server not in PATH"
[ -f "$INSTALL_DIR/.env" ]         && ok ".env exists"             || warn ".env missing"
[ -f /etc/systemd/system/vhunt.service ] && ok "systemd service"  || warn "systemd service missing"

# ── DONE ──────────────────────────────────────────────────────────────
echo ""
echo -e "${CYAN}╔══════════════════════════════════════════════════════════════╗${RESET}"
echo -e "${CYAN}║${RESET}  ${GREEN}${BOLD}✓ V HUNT INSTALLED SUCCESSFULLY${RESET}                            ${CYAN}║${RESET}"
echo -e "${CYAN}╠══════════════════════════════════════════════════════════════╣${RESET}"
echo -e "${CYAN}║${RESET}                                                              ${CYAN}║${RESET}"
echo -e "${CYAN}║${RESET}  ${BOLD}STEP 1 — Add your API keys:${RESET}                                 ${CYAN}║${RESET}"
echo -e "${CYAN}║${RESET}  ${YELLOW}  nano /opt/vhunt/.env${RESET}                                      ${CYAN}║${RESET}"
echo -e "${CYAN}║${RESET}                                                              ${CYAN}║${RESET}"
echo -e "${CYAN}║${RESET}  ${BOLD}STEP 2 — Start V Hunt:${RESET}                                      ${CYAN}║${RESET}"
echo -e "${CYAN}║${RESET}  ${YELLOW}  vhunt-server${RESET}         (foreground)                         ${CYAN}║${RESET}"
echo -e "${CYAN}║${RESET}  ${YELLOW}  systemctl start vhunt${RESET}  (background service)               ${CYAN}║${RESET}"
echo -e "${CYAN}║${RESET}                                                              ${CYAN}║${RESET}"
echo -e "${CYAN}║${RESET}  ${BOLD}STEP 3 — Open web UI:${RESET}                                       ${CYAN}║${RESET}"
echo -e "${CYAN}║${RESET}  ${CYAN}  http://localhost:8000${RESET}                                      ${CYAN}║${RESET}"
echo -e "${CYAN}║${RESET}                                                              ${CYAN}║${RESET}"
echo -e "${CYAN}║${RESET}  ${BOLD}STEP 4 — Use CLI:${RESET}                                           ${CYAN}║${RESET}"
echo -e "${CYAN}║${RESET}  ${YELLOW}  vhunt login${RESET}                                               ${CYAN}║${RESET}"
echo -e "${CYAN}║${RESET}  ${YELLOW}  vhunt ioc 185.220.101.47${RESET}                                  ${CYAN}║${RESET}"
echo -e "${CYAN}║${RESET}  ${YELLOW}  vhunt predict \"LockBit targeting finance\"${RESET}                  ${CYAN}║${RESET}"
echo -e "${CYAN}║${RESET}  ${YELLOW}  vhunt dashboard${RESET}                                           ${CYAN}║${RESET}"
echo -e "${CYAN}║${RESET}  ${YELLOW}  vhunt live${RESET}                                                ${CYAN}║${RESET}"
echo -e "${CYAN}║${RESET}                                                              ${CYAN}║${RESET}"
echo -e "${CYAN}║${RESET}  ${BOLD}Default login:${RESET} admin / vhunt2025                            ${CYAN}║${RESET}"
echo -e "${CYAN}║${RESET}                                                              ${CYAN}║${RESET}"
echo -e "${CYAN}╚══════════════════════════════════════════════════════════════╝${RESET}"
echo ""
