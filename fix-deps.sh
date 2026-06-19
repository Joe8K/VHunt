#!/bin/bash
# ═══════════════════════════════════════════════════════════════
#  V HUNT — Dependency Fix Script
#  Run this if install.sh failed on pydantic-core / Python 3.13
# ═══════════════════════════════════════════════════════════════

RED='\033[91m'; GREEN='\033[92m'; YELLOW='\033[93m'
CYAN='\033[96m'; BOLD='\033[1m'; RESET='\033[0m'

ok()  { echo -e "${GREEN}  ✓${RESET} $1"; }
err() { echo -e "${RED}  ✗${RESET} $1"; }
inf() { echo -e "${CYAN}  ·${RESET} $1"; }

INSTALL_DIR="${1:-/opt/vhunt}"
VENV="$INSTALL_DIR/venv"

echo -e "\n${BOLD}${CYAN}V HUNT — Dependency Fix (Python 3.13 compatible)${RESET}\n"

PY_VER=$(python3 -c "import sys; print(f'{sys.version_info.major}.{sys.version_info.minor}')")
inf "Python: $PY_VER  |  Venv: $VENV"

if [ ! -d "$VENV" ]; then
    inf "Creating virtual environment..."
    python3 -m venv "$VENV"
fi

inf "Upgrading pip, setuptools, wheel..."
"$VENV/bin/pip" install --upgrade pip setuptools wheel --quiet

# Install each package individually with --prefer-binary
# This ensures pre-compiled wheels are used (no Rust compilation needed)
PACKAGES=(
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

ALL_OK=true
for pkg in "${PACKAGES[@]}"; do
    if "$VENV/bin/pip" install --prefer-binary "$pkg" --quiet 2>/dev/null; then
        ok "$pkg"
    else
        err "Failed: $pkg"
        ALL_OK=false
    fi
done

# Verify
echo ""
if "$VENV/bin/python3" -c "
import fastapi, uvicorn, aiohttp, aiosqlite, pydantic, jwt, bcrypt, anthropic
print('All imports OK')
print(f'  fastapi: {fastapi.__version__}')
print(f'  pydantic: {pydantic.__version__}')
print(f'  anthropic: {anthropic.__version__}')
" 2>/dev/null; then
    echo -e "\n${GREEN}${BOLD}  ✓ All dependencies installed successfully!${RESET}"
    echo -e "\n  Now run: ${CYAN}vhunt-server${RESET}  or  ${CYAN}cd $INSTALL_DIR/backend && $VENV/bin/python3 main.py${RESET}\n"
else
    echo -e "\n${YELLOW}  Some imports failed. Trying fallback install...${RESET}"
    "$VENV/bin/pip" install --prefer-binary \
        "fastapi" "uvicorn[standard]" "aiohttp" "aiosqlite" \
        "pydantic" "python-dotenv" "pyjwt" "bcrypt" "anthropic" "python-multipart"
fi

# Also re-run database init
if [ -f "$INSTALL_DIR/backend/core/database.py" ]; then
    inf "Re-initializing database..."
    cd "$INSTALL_DIR/backend"
    "$VENV/bin/python3" -c "
import asyncio, sys
sys.path.insert(0,'.')
from core.database import init_db
asyncio.run(init_db())
print('  Database OK')
" && ok "Database initialized" || err "DB init failed (will auto-init on first run)"
fi
