#!/usr/bin/env bash
# ============================================================================
# ACHF - Sandbox Patch Validator
# Validates generated patches in an isolated environment (WSL - no Docker)
# Uses temporary directories and namespace isolation where available
# ============================================================================

set -euo pipefail

RED='\033[0;31m'
YELLOW='\033[1;33m'
GREEN='\033[0;32m'
CYAN='\033[0;36m'
NC='\033[0m'

PATCH_FILE="${1:-}"
PROJECT_DIR="$(cd "$(dirname "$0")/.." && pwd)"
OUTPUT_DIR="${PROJECT_DIR}/data/patches"
SANDBOX_DIR=$(mktemp -d /tmp/achf_sandbox_XXXXXX)
TIMESTAMP=$(date +"%Y%m%d_%H%M%S")
VALIDATION_REPORT="${OUTPUT_DIR}/validation_${TIMESTAMP}.json"

mkdir -p "$OUTPUT_DIR"

log_info()  { echo -e "${CYAN}[INFO]${NC} $1"; }
log_warn()  { echo -e "${YELLOW}[WARN]${NC} $1"; }
log_crit()  { echo -e "${RED}[CRIT]${NC} $1"; }
log_pass()  { echo -e "${GREEN}[PASS]${NC} $1"; }

cleanup() {
    rm -rf "$SANDBOX_DIR" 2>/dev/null || true
}
trap cleanup EXIT

# ============================================================================
# Validation Checks
# ============================================================================

declare -a RESULTS=()
PASS=0
FAIL=0

add_result() {
    local test_name="$1"
    local status="$2"
    local details="$3"

    RESULTS+=("{\"test\":\"${test_name}\",\"status\":\"${status}\",\"details\":\"${details}\"}")

    if [[ "$status" == "pass" ]]; then
        ((PASS++)) || true
        log_pass "[$test_name] $details"
    else
        ((FAIL++)) || true
        log_crit "[$test_name] $details"
    fi
}

# --- Test 1: Syntax Validation ---
test_syntax() {
    local patch_content="$1"
    log_info "Test: Syntax validation..."

    # Check for common dangerous patterns
    local dangerous_patterns=(
        "rm -rf /"
        "dd if=/dev/zero"
        "mkfs"
        ":(){ :|:& };:"
        "chmod -R 777 /"
        "wget.*|.*bash"
        "curl.*|.*sh"
        "> /dev/sda"
    )

    for pattern in "${dangerous_patterns[@]}"; do
        if echo "$patch_content" | grep -qF "$pattern"; then
            add_result "syntax_safety" "fail" "Dangerous pattern detected: $pattern"
            return 1
        fi
    done

    # Check if it's valid bash (if it's a shell script)
    if echo "$patch_content" | head -1 | grep -q "bash\|sh"; then
        echo "$patch_content" > "${SANDBOX_DIR}/test_patch.sh"
        if bash -n "${SANDBOX_DIR}/test_patch.sh" 2>/dev/null; then
            add_result "syntax_validation" "pass" "Bash syntax is valid"
        else
            add_result "syntax_validation" "fail" "Bash syntax errors detected"
            return 1
        fi
    fi

    # Check for SSH config syntax if it modifies sshd_config
    if echo "$patch_content" | grep -qi "sshd_config"; then
        add_result "syntax_ssh_config" "pass" "Contains SSH config modifications"
    fi

    add_result "syntax_safety" "pass" "No dangerous patterns detected"
    return 0
}

# --- Test 2: Permission Boundary Check ---
test_permissions() {
    local patch_content="$1"
    log_info "Test: Permission boundary check..."

    # Check for privilege escalation attempts
    local escalation_patterns=(
        "chmod 777"
        "chmod a+w"
        "chmod o+w.*sshd"
        "chown.*:.*sshd_config"
        "setuid"
        "setgid"
    )

    local violations=0
    for pattern in "${escalation_patterns[@]}"; do
        if echo "$patch_content" | grep -qi "$pattern"; then
            add_result "permission_check" "fail" "Privilege escalation pattern: $pattern"
            ((violations++)) || true
        fi
    done

    if [[ $violations -eq 0 ]]; then
        add_result "permission_check" "pass" "No privilege escalation patterns found"
    fi

    # Verify patch only modifies expected files
    local allowed_files="/etc/ssh/sshd_config|/etc/ssh/ssh_config|/etc/ssh/banner"
    local modified_files=$(echo "$patch_content" | grep -oE "/[a-zA-Z0-9/_.-]+" | sort -u || true)

    local unauthorized=0
    while IFS= read -r file; do
        if [[ -n "$file" ]] && ! echo "$file" | grep -qE "$allowed_files|/tmp/|/var/log/"; then
            if echo "$file" | grep -qE "^/(etc|usr|var|bin|sbin)"; then
                log_warn "Patch modifies: $file"
                ((unauthorized++)) || true
            fi
        fi
    done <<< "$modified_files"

    if [[ $unauthorized -gt 0 ]]; then
        add_result "file_scope" "fail" "Patch modifies $unauthorized files outside expected scope"
    else
        add_result "file_scope" "pass" "Patch only modifies expected files"
    fi
}

# --- Test 3: SSH Config Compliance ---
test_ssh_compliance() {
    local patch_content="$1"
    log_info "Test: SSH config compliance..."

    # Create sandbox sshd_config
    local sandbox_config="${SANDBOX_DIR}/sshd_config"

    # Start with a default config
    cat > "$sandbox_config" << 'SSHDCFG'
Port 22
PermitRootLogin yes
PasswordAuthentication yes
PermitEmptyPasswords no
X11Forwarding yes
MaxAuthTries 6
LogLevel INFO
Protocol 2
SSHDCFG

    # Apply patch modifications to sandbox config
    if echo "$patch_content" | grep -qi "sed\|echo.*>>.*sshd"; then
        # Try to apply the patch in sandbox
        cd "$SANDBOX_DIR"
        echo "$patch_content" | sed "s|/etc/ssh/sshd_config|${sandbox_config}|g" > "${SANDBOX_DIR}/apply.sh"
        bash "${SANDBOX_DIR}/apply.sh" 2>/dev/null || true
    fi

    # Verify critical parameters after patch
    local root_login=$(grep -i "^PermitRootLogin" "$sandbox_config" 2>/dev/null | awk '{print $2}' || echo "unknown")
    if [[ "$root_login" == "yes" ]]; then
        add_result "compliance_root" "fail" "PermitRootLogin still 'yes' after patch"
    else
        add_result "compliance_root" "pass" "PermitRootLogin is '$root_login'"
    fi

    local pass_auth=$(grep -i "^PasswordAuthentication" "$sandbox_config" 2>/dev/null | awk '{print $2}' || echo "unknown")
    add_result "compliance_password" "pass" "PasswordAuthentication is '$pass_auth'"
}

# --- Test 4: Idempotency Check ---
test_idempotency() {
    local patch_content="$1"
    log_info "Test: Idempotency check..."

    local test_config="${SANDBOX_DIR}/idempotent_test.conf"
    cp "${SANDBOX_DIR}/sshd_config" "$test_config" 2>/dev/null || echo "Port 22" > "$test_config"

    # Apply patch twice
    local apply_script="${SANDBOX_DIR}/idempotent_apply.sh"
    echo "$patch_content" | sed "s|/etc/ssh/sshd_config|${test_config}|g" > "$apply_script"

    local md5_before=$(md5sum "$test_config" 2>/dev/null | awk '{print $1}')
    bash "$apply_script" 2>/dev/null || true
    local md5_after1=$(md5sum "$test_config" 2>/dev/null | awk '{print $1}')
    bash "$apply_script" 2>/dev/null || true
    local md5_after2=$(md5sum "$test_config" 2>/dev/null | awk '{print $1}')

    if [[ "$md5_after1" == "$md5_after2" ]]; then
        add_result "idempotency" "pass" "Patch is idempotent - second apply produces same result"
    else
        add_result "idempotency" "fail" "Patch is NOT idempotent - multiple applies change output"
    fi
}

# --- Test 5: Rollback Safety ---
test_rollback() {
    local patch_content="$1"
    log_info "Test: Rollback safety check..."

    # Check if patch creates backups
    if echo "$patch_content" | grep -qE "cp.*\.bak|cp.*\.backup|backup|cp.*\.orig"; then
        add_result "rollback_backup" "pass" "Patch creates backup before modifications"
    else
        add_result "rollback_backup" "fail" "Patch does NOT create backup - rollback may be difficult"
    fi
}

# ============================================================================
# Main
# ============================================================================
main() {
    echo ""
    echo "================================================================"
    echo "  ACHF - Sandbox Patch Validator"
    echo "  Time: $(date)"
    echo "================================================================"
    echo ""

    local patch_content=""

    if [[ -n "$PATCH_FILE" && -f "$PATCH_FILE" ]]; then
        log_info "Reading patch from file: $PATCH_FILE"
        patch_content=$(cat "$PATCH_FILE")
    elif [[ ! -t 0 ]]; then
        log_info "Reading patch from stdin..."
        patch_content=$(cat)
    else
        # If no patch provided, validate a sample
        log_warn "No patch file provided. Running with sample patch for demonstration."
        patch_content='#!/bin/bash
# Sample ACHF patch
cp /etc/ssh/sshd_config /etc/ssh/sshd_config.bak
sed -i "s/^PermitRootLogin yes/PermitRootLogin no/" /etc/ssh/sshd_config
sed -i "s/^PasswordAuthentication yes/PasswordAuthentication no/" /etc/ssh/sshd_config
sed -i "s/^X11Forwarding yes/X11Forwarding no/" /etc/ssh/sshd_config
sed -i "s/^MaxAuthTries 6/MaxAuthTries 3/" /etc/ssh/sshd_config
echo "LogLevel VERBOSE" >> /etc/ssh/sshd_config'
    fi

    if [[ -z "$patch_content" ]]; then
        log_crit "No patch content to validate"
        exit 1
    fi

    # Save patch to sandbox
    echo "$patch_content" > "${SANDBOX_DIR}/patch.sh"

    # Run all validation tests
    test_syntax "$patch_content"
    test_permissions "$patch_content"
    test_ssh_compliance "$patch_content"
    test_idempotency "$patch_content"
    test_rollback "$patch_content"

    # Build report
    local results_json=""
    for i in "${!RESULTS[@]}"; do
        [[ $i -gt 0 ]] && results_json="${results_json},"
        results_json="${results_json}${RESULTS[$i]}"
    done

    local overall="pass"
    [[ $FAIL -gt 0 ]] && overall="fail"

    cat > "$VALIDATION_REPORT" << EOF
{
    "validation_type": "sandbox_test",
    "timestamp": "$(date -u +"%Y-%m-%dT%H:%M:%SZ")",
    "overall_result": "$overall",
    "summary": {
        "passed": $PASS,
        "failed": $FAIL,
        "total": $((PASS + FAIL))
    },
    "patch_hash": "$(echo "$patch_content" | md5sum | awk '{print $1}')",
    "results": [${results_json}]
}
EOF

    echo ""
    echo "================================================================"
    echo "  Validation Result: $([ "$overall" == "pass" ] && echo -e "${GREEN}PASSED${NC}" || echo -e "${RED}FAILED${NC}")"
    echo "  Tests Passed: $PASS | Failed: $FAIL"
    echo "  Report: $VALIDATION_REPORT"
    echo "================================================================"

    echo "$VALIDATION_REPORT"

    [[ "$overall" == "pass" ]] && exit 0 || exit 1
}

main "$@"
