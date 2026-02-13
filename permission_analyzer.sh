#!/usr/bin/env bash
# ============================================================================
# ACHF - File Permission Analyzer
# Checks SSH-related file and directory permissions for security weaknesses
# ============================================================================

set -euo pipefail

RED='\033[0;31m'
YELLOW='\033[1;33m'
GREEN='\033[0;32m'
CYAN='\033[0;36m'
NC='\033[0m'

OUTPUT_DIR="${1:-$(dirname "$0")/../data/snapshots}"
TIMESTAMP=$(date +"%Y%m%d_%H%M%S")
REPORT_FILE="${OUTPUT_DIR}/permission_scan_${TIMESTAMP}.json"

mkdir -p "$OUTPUT_DIR"

log_info()  { echo -e "${CYAN}[INFO]${NC} $1"; }
log_warn()  { echo -e "${YELLOW}[WARN]${NC} $1"; }
log_crit()  { echo -e "${RED}[CRIT]${NC} $1"; }
log_pass()  { echo -e "${GREEN}[PASS]${NC} $1"; }

declare -a FINDINGS=()
VULN_COUNT=0
WARN_COUNT=0
PASS_COUNT=0

add_finding() {
    local severity="$1"
    local file_path="$2"
    local current="$3"
    local expected="$4"
    local description="$5"

    FINDINGS+=("{\"severity\":\"${severity}\",\"path\":\"${file_path}\",\"current_permissions\":\"${current}\",\"expected_permissions\":\"${expected}\",\"description\":\"${description}\"}")

    case "$severity" in
        critical|high) ((VULN_COUNT++)) || true; log_crit "$description" ;;
        medium)        ((WARN_COUNT++)) || true; log_warn "$description" ;;
        *)             ((PASS_COUNT++)) || true; log_pass "$description" ;;
    esac
}

# ============================================================================
# Permission check helper
# ============================================================================
check_file_perms() {
    local file_path="$1"
    local max_perms="$2"
    local description="$3"
    local severity="${4:-high}"

    if [[ ! -e "$file_path" ]]; then
        add_finding "info" "$file_path" "not found" "$max_perms" \
            "$file_path does not exist"
        return
    fi

    local actual_perms=$(stat -c "%a" "$file_path" 2>/dev/null || echo "unknown")
    local actual_owner=$(stat -c "%U" "$file_path" 2>/dev/null || echo "unknown")

    if [[ "$actual_perms" == "unknown" ]]; then
        add_finding "medium" "$file_path" "cannot read" "$max_perms" \
            "Cannot determine permissions for $file_path"
        return
    fi

    # Compare numeric permissions
    if [[ "$actual_perms" -gt "$max_perms" ]]; then
        add_finding "$severity" "$file_path" "$actual_perms" "$max_perms" \
            "$description: $file_path has permissions $actual_perms (max: $max_perms)"
    else
        add_finding "pass" "$file_path" "$actual_perms" "$max_perms" \
            "$file_path permissions OK ($actual_perms)"
    fi
}

check_ownership() {
    local file_path="$1"
    local expected_owner="$2"
    local description="$3"

    if [[ ! -e "$file_path" ]]; then
        return
    fi

    local actual_owner=$(stat -c "%U" "$file_path" 2>/dev/null || echo "unknown")

    if [[ "$actual_owner" != "$expected_owner" && "$actual_owner" != "root" ]]; then
        add_finding "high" "$file_path" "owner:$actual_owner" "owner:$expected_owner" \
            "$description: owned by $actual_owner (expected $expected_owner)"
    fi
}

# ============================================================================
# Checks
# ============================================================================
check_sshd_config() {
    log_info "Checking sshd_config permissions..."
    check_file_perms "/etc/ssh/sshd_config" "600" "sshd_config too permissive" "critical"
    check_ownership "/etc/ssh/sshd_config" "root" "sshd_config wrong owner"
}

check_ssh_directory() {
    log_info "Checking /etc/ssh/ directory..."
    check_file_perms "/etc/ssh" "755" "SSH directory too permissive" "high"
}

check_host_keys() {
    log_info "Checking SSH host key permissions..."
    for key_file in /etc/ssh/ssh_host_*_key; do
        if [[ -f "$key_file" ]]; then
            check_file_perms "$key_file" "600" "Host private key too permissive" "critical"
        fi
    done

    for pub_file in /etc/ssh/ssh_host_*_key.pub; do
        if [[ -f "$pub_file" ]]; then
            check_file_perms "$pub_file" "644" "Host public key too permissive" "medium"
        fi
    done
}

check_user_ssh_dirs() {
    log_info "Checking user .ssh directories..."
    local current_user=$(whoami)
    local home_dir=$(eval echo "~$current_user")

    if [[ -d "$home_dir/.ssh" ]]; then
        check_file_perms "$home_dir/.ssh" "700" "User .ssh dir too permissive" "high"

        if [[ -f "$home_dir/.ssh/authorized_keys" ]]; then
            check_file_perms "$home_dir/.ssh/authorized_keys" "600" \
                "authorized_keys too permissive" "high"
        fi

        if [[ -f "$home_dir/.ssh/id_rsa" ]]; then
            check_file_perms "$home_dir/.ssh/id_rsa" "600" \
                "Private key too permissive" "critical"
        fi

        if [[ -f "$home_dir/.ssh/id_ed25519" ]]; then
            check_file_perms "$home_dir/.ssh/id_ed25519" "600" \
                "Private key too permissive" "critical"
        fi

        if [[ -f "$home_dir/.ssh/config" ]]; then
            check_file_perms "$home_dir/.ssh/config" "600" \
                "SSH client config too permissive" "medium"
        fi

        if [[ -f "$home_dir/.ssh/known_hosts" ]]; then
            check_file_perms "$home_dir/.ssh/known_hosts" "644" \
                "known_hosts too permissive" "low"
        fi
    else
        add_finding "info" "$home_dir/.ssh" "not found" "700" \
            "No .ssh directory for user $current_user"
    fi
}

check_world_writable_scripts() {
    log_info "Checking for world-writable scripts in common paths..."
    local found=0

    while IFS= read -r -d '' script; do
        if [[ -f "$script" && -x "$script" ]]; then
            local perms=$(stat -c "%a" "$script" 2>/dev/null || echo "000")
            # Check if world-writable (last digit >= 2)
            local world_perm=$((perms % 10))
            if [[ $world_perm -ge 2 ]]; then
                add_finding "high" "$script" "$perms" "755" \
                    "World-writable executable script found: $script"
                ((found++)) || true
            fi
        fi
    done < <(find /usr/local/bin /usr/bin /etc/cron.d /etc/cron.daily 2>/dev/null -type f -print0 || true)

    if [[ $found -eq 0 ]]; then
        add_finding "pass" "system scripts" "secure" "no world-writable" \
            "No world-writable scripts found in common paths"
    fi
}

check_suid_files() {
    log_info "Checking for suspicious SUID/SGID SSH-related binaries..."
    local suid_list=$(find /usr/bin /usr/sbin /usr/local/bin 2>/dev/null \
        -type f \( -perm -4000 -o -perm -2000 \) \
        -name "*ssh*" 2>/dev/null || true)

    if [[ -n "$suid_list" ]]; then
        while IFS= read -r suid_file; do
            add_finding "medium" "$suid_file" "SUID/SGID" "no SUID" \
                "SUID/SGID SSH-related binary found: $suid_file"
        done <<< "$suid_list"
    else
        add_finding "pass" "ssh binaries" "no SUID" "no SUID" \
            "No suspicious SUID/SGID SSH binaries found"
    fi
}

# ============================================================================
# Main
# ============================================================================
main() {
    echo ""
    echo "================================================================"
    echo "  ACHF - File Permission Analyzer"
    echo "  Time: $(date)"
    echo "================================================================"
    echo ""

    check_sshd_config
    check_ssh_directory
    check_host_keys
    check_user_ssh_dirs
    check_world_writable_scripts
    check_suid_files

    # Build JSON report
    local findings_json=""
    for i in "${!FINDINGS[@]}"; do
        [[ $i -gt 0 ]] && findings_json="${findings_json},"
        findings_json="${findings_json}${FINDINGS[$i]}"
    done

    cat > "$REPORT_FILE" << EOF
{
    "scan_type": "permission_analysis",
    "timestamp": "$(date -u +"%Y-%m-%dT%H:%M:%SZ")",
    "hostname": "$(hostname)",
    "user": "$(whoami)",
    "summary": {
        "critical_and_high": $VULN_COUNT,
        "warnings": $WARN_COUNT,
        "passed": $PASS_COUNT,
        "total_checks": $((VULN_COUNT + WARN_COUNT + PASS_COUNT))
    },
    "findings": [${findings_json}]
}
EOF

    echo ""
    echo "================================================================"
    echo "  Permission Scan Summary"
    echo "  Critical/High: $VULN_COUNT | Warnings: $WARN_COUNT | Passed: $PASS_COUNT"
    echo "  Report: $REPORT_FILE"
    echo "================================================================"

    echo "$REPORT_FILE"
}

main "$@"
