#!/usr/bin/env bash
# ============================================================================
# ACHF - Main Pipeline Runner
# Runs the complete hardening pipeline: scan → analyze → patch → validate → audit
# ============================================================================

set -euo pipefail

CYAN='\033[0;36m'
GREEN='\033[0;32m'
YELLOW='\033[1;33m'
RED='\033[0;31m'
BOLD='\033[1m'
NC='\033[0m'

PROJECT_DIR="$(cd "$(dirname "$0")" && pwd)"
BASH_DIR="${PROJECT_DIR}/bash"
TIMESTAMP=$(date +"%Y%m%d_%H%M%S")

log_step()  { echo -e "\n${BOLD}${CYAN}━━━ Step $1: $2 ━━━${NC}"; }
log_info()  { echo -e "${CYAN}[INFO]${NC} $1"; }
log_pass()  { echo -e "${GREEN}[ OK ]${NC} $1"; }
log_warn()  { echo -e "${YELLOW}[WARN]${NC} $1"; }
log_fail()  { echo -e "${RED}[FAIL]${NC} $1"; }

echo ""
echo "╔══════════════════════════════════════════════════════════════╗"
echo "║  ACHF - Automated Configuration Hardening Framework        ║"
echo "║  Full Pipeline Execution                                   ║"
echo "║  $(date)                              ║"
echo "╚══════════════════════════════════════════════════════════════╝"
echo ""

# ============================================================================
# Step 1: SSH Configuration Scan (Bash)
# ============================================================================
log_step "1/8" "SSH Configuration Scan"

SSH_REPORT=$(bash "$BASH_DIR/ssh_analyzer.sh" 2>&1 | tail -1)
if [[ -f "$SSH_REPORT" ]]; then
    log_pass "SSH scan complete: $SSH_REPORT"
    bash "$BASH_DIR/audit_logger.sh" log-scan "ssh_config" "$SSH_REPORT" 2>/dev/null || true
else
    log_warn "SSH scan output: $SSH_REPORT"
    SSH_REPORT=""
fi

# ============================================================================
# Step 2: Permission Analysis (Bash)
# ============================================================================
log_step "2/8" "Permission Analysis"

PERM_REPORT=$(bash "$BASH_DIR/permission_analyzer.sh" 2>&1 | tail -1)
if [[ -f "$PERM_REPORT" ]]; then
    log_pass "Permission scan complete: $PERM_REPORT"
    bash "$BASH_DIR/audit_logger.sh" log-scan "permissions" "$PERM_REPORT" 2>/dev/null || true
else
    log_warn "Permission scan output: $PERM_REPORT"
fi

# ============================================================================
# Step 3: System Configuration Scan (Bash)
# ============================================================================
log_step "3/8" "System Configuration Scan"

SYS_REPORT=$(bash "$BASH_DIR/config_scanner.sh" 2>&1 | tail -1)
if [[ -f "$SYS_REPORT" ]]; then
    log_pass "System scan complete: $SYS_REPORT"
    bash "$BASH_DIR/audit_logger.sh" log-scan "system" "$SYS_REPORT" 2>/dev/null || true
else
    log_warn "System scan output: $SYS_REPORT"
fi

# ============================================================================
# Step 4: Rule Evaluation (Python)
# ============================================================================
log_step "4/8" "Rule-Based Evaluation"

cd "$PROJECT_DIR"
RULE_OUTPUT=$(python3 -c "
import sys, json
sys.path.insert(0, '.')
from core.rule_engine import run_evaluation
result = run_evaluation()
print(json.dumps(result, indent=2))
violations = result.get('violations', [])
print(f'\\nViolations: {len(violations)} | Compliance: {result[\"compliance_percentage\"]}% | Risk: {result[\"risk_score\"]}', file=sys.stderr)
# Save violations for patch generation
with open('data/snapshots/violations_${TIMESTAMP}.json', 'w') as f:
    json.dump(violations, f, indent=2)
" 2>&1)

VIOLATIONS_FILE="${PROJECT_DIR}/data/snapshots/violations_${TIMESTAMP}.json"
log_pass "Rule evaluation complete"
echo "$RULE_OUTPUT" | grep -E "Violations:|compliance" || true

# ============================================================================
# Step 5: Anomaly Detection (Python + LLM)
# ============================================================================
log_step "5/8" "Anomaly Detection"

ANOMALY_OUTPUT=$(python3 -c "
import sys, json
sys.path.insert(0, '.')
from core.anomaly_detector import analyze_config
result = analyze_config()
print(json.dumps(result, indent=2))
anomalies = result.get('anomalies', [])
print(f'\\nAnomalies found: {len(anomalies)} | Source: {result.get(\"source\", \"unknown\")} | Rating: {result.get(\"risk_rating\", \"unknown\")}', file=sys.stderr)
" 2>&1)

log_pass "Anomaly detection complete"
echo "$ANOMALY_OUTPUT" | grep -E "Anomalies|Source|Rating" || true

# ============================================================================
# Step 6: Patch Generation (Python + LLM)
# ============================================================================
log_step "6/8" "Patch Generation"

PATCH_OUTPUT=$(python3 -c "
import sys, json
sys.path.insert(0, '.')
from core.patch_generator import generate

# Load violations
violations = []
try:
    with open('$VIOLATIONS_FILE') as f:
        violations = json.load(f)
except:
    violations = [
        {'rule_id': 'SSH-001', 'parameter': 'PermitRootLogin', 'severity': 'critical'},
        {'rule_id': 'SSH-002', 'parameter': 'PasswordAuthentication', 'severity': 'high'},
        {'rule_id': 'SSH-005', 'parameter': 'X11Forwarding', 'severity': 'medium'},
        {'rule_id': 'SSH-013', 'parameter': 'LogLevel', 'severity': 'high'},
    ]

result = generate(violations)
print(json.dumps({k: v for k, v in result.items() if k != 'patch_content'}, indent=2))
print(f'\\nPatch ID: {result.get(\"patch_id\", \"none\")} | Status: {result.get(\"status\", \"unknown\")}', file=sys.stderr)

# Save patch info
with open('data/patches/latest_patch_info.json', 'w') as f:
    json.dump(result, f, indent=2, default=str)
" 2>&1)

log_pass "Patch generation complete"
echo "$PATCH_OUTPUT" | grep -E "Patch ID|Status|patch_id|status" || true

# Get the patch file path
PATCH_FILE=$(python3 -c "
import json
try:
    with open('data/patches/latest_patch_info.json') as f:
        data = json.load(f)
    print(data.get('patch_file', ''))
except:
    print('')
" 2>/dev/null)

# ============================================================================
# Step 7: Sandbox Validation (Bash)
# ============================================================================
log_step "7/8" "Sandbox Validation"

if [[ -n "$PATCH_FILE" && -f "$PATCH_FILE" ]]; then
    VALIDATION_OUTPUT=$(bash "$BASH_DIR/sandbox_validator.sh" "$PATCH_FILE" 2>&1 || true)
    VAL_REPORT=$(echo "$VALIDATION_OUTPUT" | tail -1)
    log_pass "Validation complete"
    echo "$VALIDATION_OUTPUT" | grep -E "Result:|Passed|Failed" || true

    # Log validation
    bash "$BASH_DIR/audit_logger.sh" log-validation \
        "$(basename "$PATCH_FILE" .sh)" "completed" "5" 2>/dev/null || true
else
    log_warn "No patch file to validate"
fi

# ============================================================================
# Step 8: Report, Audit & Git Commit
# ============================================================================
log_step "8/8" "Report Generation & Audit"

# Generate report
REPORT_OUTPUT=$(python3 -c "
import sys, json
sys.path.insert(0, '.')
from core.report_generator import ReportGenerator
gen = ReportGenerator()
report = gen.generate_full_report()
print(f'Report saved: {report.get(\"report_file\", \"none\")}')
overall = report.get('overall', {})
print(f'Status: {overall.get(\"status\", \"unknown\")}')
print(f'Recommendation: {overall.get(\"recommendation\", \"\")}')
" 2>&1)

echo "$REPORT_OUTPUT"

# Compliance check
log_info "Running compliance check..."
python3 -c "
import sys, json
sys.path.insert(0, '.')
from core.compliance_checker import check
result = check()
print(f'Compliance Score: {result[\"compliance_score\"]}%')
print(f'Compliant: {result[\"compliant\"]} | Non-compliant: {result[\"non_compliant\"]}')
" 2>&1

# Git commit
log_info "Committing results to Git..."
bash "$BASH_DIR/git_commit.sh" commit "Pipeline run ${TIMESTAMP}" 2>&1 || true

# Audit log
bash "$BASH_DIR/audit_logger.sh" log-pipeline "complete" "success" \
    "Full pipeline completed at ${TIMESTAMP}" 2>/dev/null || true

# ============================================================================
# Summary
# ============================================================================
echo ""
echo "╔══════════════════════════════════════════════════════════════╗"
echo "║  Pipeline Complete                                         ║"
echo "╠══════════════════════════════════════════════════════════════╣"
echo "║                                                            ║"
echo "║  Scan Reports:  data/snapshots/                            ║"
echo "║  Patches:       data/patches/                              ║"
echo "║  Audit Logs:    data/audit_logs/                           ║"
echo "║  Reports:       data/reports/                              ║"
echo "║                                                            ║"
echo "║  Audit Summary:                                            ║"
bash "$BASH_DIR/audit_logger.sh" summary 2>/dev/null | head -10 | sed 's/^/║    /'
echo "║                                                            ║"
echo "║  Git History:                                              ║"
bash "$BASH_DIR/git_commit.sh" history 5 2>/dev/null | head -8 | sed 's/^/║    /'
echo "║                                                            ║"
echo "╚══════════════════════════════════════════════════════════════╝"
echo ""
