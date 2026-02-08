#!/bin/bash
# ═══════════════════════════════════════════════════════════
# BountyHound — One-shot VPS installer
# Run: bash install.sh
# ═══════════════════════════════════════════════════════════
set -e

GREEN='\033[0;32m'
NC='\033[0m'
log() { echo -e "${GREEN}[BountyHound]${NC} $1"; }

SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"
cd "$SCRIPT_DIR"

# ─── Python venv ──────────────────────────────────────────
log "Setting up Python virtual environment..."
python3 -m venv venv 2>/dev/null || {
    log "Installing python3-venv..."
    apt-get install -y python3-venv python3-full 2>/dev/null || snap install python3 2>/dev/null || true
    python3 -m venv venv
}
source venv/bin/activate
pip install -r requirements.txt

# ─── Directories ──────────────────────────────────────────
mkdir -p data reports

# ─── Test ─────────────────────────────────────────────────
log "Testing..."
python3 -c "from config.loader import load_config; from scanner.pipeline import ScanPipeline; print('Imports OK')"

log "═══════════════════════════════════════════"
log "  BountyHound installed!"
log ""
log "  Quick start:"
log "    source venv/bin/activate"
log "    python3 bountyhound.py"
log ""
log "  Dashboard: http://YOUR_IP:8080"
log ""
log "  Configure: nano config/settings.yaml"
log "    or use environment variables"
log "═══════════════════════════════════════════"
