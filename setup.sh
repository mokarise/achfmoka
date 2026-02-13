

set -euo pipefail

CYAN='\033[0;36m'
GREEN='\033[0;32m'
YELLOW='\033[1;33m'
RED='\033[0;31m'
NC='\033[0m'

PROJECT_DIR="$(cd "$(dirname "$0")" && pwd)"

log_info()  { echo -e "${CYAN}[SETUP]${NC} $1"; }
log_pass()  { echo -e "${GREEN}[  OK ]${NC} $1"; }
log_warn()  { echo -e "${YELLOW}[WARN ]${NC} $1"; }
log_fail()  { echo -e "${RED}[FAIL ]${NC} $1"; }

echo ""
echo "================================================================"
echo "  ACHF - Automated Configuration Hardening Framework"
echo "  Setup Script"
echo "================================================================"
echo ""


log_info "Checking Python..."
if command -v python3 &>/dev/null; then
    PY_VERSION=$(python3 --version 2>&1 | awk '{print $2}')
    PY_MAJOR=$(echo "$PY_VERSION" | cut -d. -f1)
    PY_MINOR=$(echo "$PY_VERSION" | cut -d. -f2)
    if [[ "$PY_MAJOR" -ge 3 && "$PY_MINOR" -ge 10 ]]; then
        log_pass "Python $PY_VERSION found"
    else
        log_warn "Python $PY_VERSION found (3.10+ recommended)"
    fi
else
    log_fail "Python 3 not found. Please install python3."
    exit 1
fi

# ============================================================================
# 2. Install Python dependencies
# ============================================================================
log_info "Installing Python dependencies..."

pip3 install --quiet --break-system-packages \
    anthropic \
    mcp \
    pydantic \
    httpx \
    2>/dev/null || \
pip3 install --quiet \
    anthropic \
    mcp \
    pydantic \
    httpx \
    2>/dev/null || \
log_warn "Some pip packages may have failed to install. Continuing..."

log_pass "Python dependencies installed"

# ============================================================================
# 3. Check system tools
# ============================================================================
log_info "Checking system tools..."

for tool in bash git ssh bc; do
    if command -v "$tool" &>/dev/null; then
        log_pass "$tool found"
    else
        log_warn "$tool not found - some features may be limited"
    fi
done

# ============================================================================
# 4. Make bash scripts executable
# ============================================================================
log_info "Setting script permissions..."
chmod +x "$PROJECT_DIR"/bash/*.sh
chmod +x "$PROJECT_DIR"/setup.sh
chmod +x "$PROJECT_DIR"/run.sh 2>/dev/null || true
log_pass "Scripts are executable"

# ============================================================================
# 5. Create data directories
# ============================================================================
log_info "Creating data directories..."
mkdir -p "$PROJECT_DIR"/data/{audit_logs,patches,snapshots,reports}
log_pass "Data directories created"

# ============================================================================
# 6. Initialize Git repository
# ============================================================================
log_info "Initializing Git repository..."
bash "$PROJECT_DIR/bash/git_commit.sh" init
log_pass "Git repository initialized"

# ============================================================================
# 7. Verify core modules
# ============================================================================
log_info "Verifying Python modules..."
cd "$PROJECT_DIR"

python3 -c "
import sys
sys.path.insert(0, '.')
modules_ok = True

try:
    from core.rule_engine import RuleEngine
    print('  ✓ rule_engine')
except Exception as e:
    print(f'  ✗ rule_engine: {e}')
    modules_ok = False

try:
    from core.safety_filter import SafetyFilter
    print('  ✓ safety_filter')
except Exception as e:
    print(f'  ✗ safety_filter: {e}')
    modules_ok = False

try:
    from core.anomaly_detector import AnomalyDetector
    print('  ✓ anomaly_detector')
except Exception as e:
    print(f'  ✗ anomaly_detector: {e}')
    modules_ok = False

try:
    from core.patch_generator import PatchGenerator
    print('  ✓ patch_generator')
except Exception as e:
    print(f'  ✗ patch_generator: {e}')
    modules_ok = False

try:
    from core.compliance_checker import ComplianceChecker
    print('  ✓ compliance_checker')
except Exception as e:
    print(f'  ✗ compliance_checker: {e}')
    modules_ok = False

try:
    from core.report_generator import ReportGenerator
    print('  ✓ report_generator')
except Exception as e:
    print(f'  ✗ report_generator: {e}')
    modules_ok = False

if modules_ok:
    print('  All modules verified!')
else:
    print('  Some modules failed - check errors above')
    sys.exit(1)
" 2>&1

log_pass "Module verification complete"

# ============================================================================
# 8. Check API key
# ============================================================================
if [[ -n "${ANTHROPIC_API_KEY:-}" ]]; then
    log_pass "ANTHROPIC_API_KEY is set (LLM features enabled)"
else
    log_warn "ANTHROPIC_API_KEY not set. LLM features will use fallback mode."
    log_info "Set it with: export ANTHROPIC_API_KEY='your-key'"
fi

# ============================================================================
# Done
# ============================================================================
echo ""
echo "================================================================"
echo -e "  ${GREEN}Setup Complete!${NC}"
echo ""
echo "  Quick start:"
echo "    export ANTHROPIC_API_KEY='your-key'  # Optional"
echo "    ./run.sh                              # Run full pipeline"
echo ""
echo "  MCP Server:"
echo "    python3 mcp_server/server.py          # Start MCP server"
echo ""
echo "  Individual scripts:"
echo "    bash bash/ssh_analyzer.sh             # Scan SSH config"
echo "    bash bash/permission_analyzer.sh      # Check permissions"
echo "    bash bash/config_scanner.sh           # System scan"
echo "    python3 core/rule_engine.py           # Rule evaluation"
echo "    python3 core/safety_filter.py         # Safety filter demo"
echo "================================================================"
echo ""
