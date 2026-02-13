#!/usr/bin/env bash
# ============================================================================
# ACHF - System Configuration Scanner
# Scans system-wide security settings relevant to SSH hardening
# ============================================================================

set -euo pipefail

RED='\033[0;31m'
YELLOW='\033[1;33m'
GREEN='\033[0;32m'
CYAN='\033[0;36m'
NC='\033[0m'

OUTPUT_DIR="${1:-$(dirname "$0")/../data/snapshots}"
TIMESTAMP=$(date +"%Y%m%d_%H%M%S")
REPORT_FILE="${OUTPUT_DIR}/system_scan_${TIMESTAMP}.json"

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
    local check="$2"
    local current="$3"
    local expected="$4"
    local description="$5"

    FINDINGS+=("{\"severity\":\"${severity}\",\"check\":\"${check}\",\"current\":\"${current}\",\"expected\":\"${expected}\",\"description\":\"${description}\"}")

    case "$severity" in
        critical|high) ((VULN_COUNT++)) || true; log_crit "$description" ;;
        medium)        ((WARN_COUNT++)) || true; log_warn "$description" ;;
        *)             ((PASS_COUNT++)) || true; log_pass "$description" ;;
    esac
}

# ============================================================================
# System Checks
# ============================================================================

check_ssh_service() {
    log_info "Checking SSH service status..."
    if command -v systemctl &>/dev/null; then
        local status=$(systemctl is-active sshd 2>/dev/null || systemctl is-active ssh 2>/dev/null || echo "inactive")
        if [[ "$status" == "active" ]]; then
            add_finding "pass" "ssh_service" "active" "active" "SSH service is running"
        else
            add_finding "info" "ssh_service" "$status" "active" "SSH service is $status"
        fi
    else
        local running=$(pgrep -c sshd 2>/dev/null || echo "0")
        add_finding "info" "ssh_service" "pgrep:$running" "running" \
            "SSH daemon processes found: $running"
    fi
}

check_ssh_version() {
    log_info "Checking SSH version..."
    if command -v ssh &>/dev/null; then
        local version=$(ssh -V 2>&1 | head -1)
        add_finding "info" "ssh_version" "$version" "latest" "SSH version: $version"
    else
        add_finding "medium" "ssh_version" "not found" "installed" "SSH client not found"
    fi
}

check_firewall_status() {
    log_info "Checking firewall status..."
    local fw_active="false"

    if command -v ufw &>/dev/null; then
        local ufw_status=$(ufw status 2>/dev/null | head -1 || echo "unknown")
        if echo "$ufw_status" | grep -qi "active"; then
            fw_active="true"
            add_finding "pass" "firewall_ufw" "active" "active" "UFW firewall is active"
        else
            add_finding "high" "firewall_ufw" "inactive" "active" \
                "UFW firewall is not active - SSH port may be exposed"
        fi
    fi

    if command -v iptables &>/dev/null; then
        local rules=$(iptables -L -n 2>/dev/null | grep -c "22" || echo "0")
        if [[ "$rules" -gt 0 ]]; then
            fw_active="true"
            add_finding "pass" "firewall_iptables" "rules:$rules" "configured" \
                "iptables has $rules SSH-related rules"
        fi
    fi

    if [[ "$fw_active" == "false" ]]; then
        add_finding "high" "firewall" "none detected" "active" \
            "No active firewall detected protecting SSH"
    fi
}

check_fail2ban() {
    log_info "Checking Fail2Ban status..."
    if command -v fail2ban-client &>/dev/null; then
        local status=$(fail2ban-client status sshd 2>/dev/null && echo "active" || echo "inactive")
        if [[ "$status" == "active" ]]; then
            add_finding "pass" "fail2ban" "active" "active" \
                "Fail2Ban SSH jail is active"
        else
            add_finding "medium" "fail2ban" "installed but inactive" "active" \
                "Fail2Ban is installed but SSH jail is not active"
        fi
    else
        add_finding "medium" "fail2ban" "not installed" "installed" \
            "Fail2Ban not installed - no brute force protection"
    fi
}

check_listening_ports() {
    log_info "Checking SSH listening ports..."
    local ssh_ports=$(ss -tlnp 2>/dev/null | grep -E ":22\s" || \
                      netstat -tlnp 2>/dev/null | grep ":22 " || echo "none")

    if [[ "$ssh_ports" != "none" ]]; then
        local port_count=$(echo "$ssh_ports" | wc -l)
        local listen_addrs=$(echo "$ssh_ports" | awk '{print $4}' | tr '\n' ', ')
        add_finding "info" "ssh_ports" "$listen_addrs" "specific IPs" \
            "SSH listening on: $listen_addrs"

        if echo "$ssh_ports" | grep -q "0.0.0.0:22\|:::22"; then
            add_finding "medium" "ssh_bind_address" "0.0.0.0/::*" "specific IP" \
                "SSH is listening on all interfaces - consider binding to specific IP"
        fi
    fi
}

check_password_policy() {
    log_info "Checking password policy..."
    if [[ -f /etc/login.defs ]]; then
        local pass_max=$(grep "^PASS_MAX_DAYS" /etc/login.defs 2>/dev/null | awk '{print $2}' || echo "99999")
        local pass_min=$(grep "^PASS_MIN_DAYS" /etc/login.defs 2>/dev/null | awk '{print $2}' || echo "0")
        local pass_len=$(grep "^PASS_MIN_LEN" /etc/login.defs 2>/dev/null | awk '{print $2}' || echo "5")

        if [[ "$pass_max" -gt 90 ]]; then
            add_finding "medium" "password_max_days" "$pass_max" "90" \
                "Password max age is $pass_max days (recommend 90)"
        else
            add_finding "pass" "password_max_days" "$pass_max" "90" \
                "Password max age is acceptable ($pass_max days)"
        fi
    fi
}

check_authorized_keys_command() {
    log_info "Checking for AuthorizedKeysCommand..."
    local akc=$(grep -i "^AuthorizedKeysCommand" /etc/ssh/sshd_config 2>/dev/null | awk '{print $2}' || echo "none")
    if [[ "$akc" != "none" && -n "$akc" ]]; then
        add_finding "info" "authorized_keys_command" "$akc" "none/custom" \
            "AuthorizedKeysCommand is configured: $akc"
    fi
}

check_system_logging() {
    log_info "Checking system logging..."
    if command -v journalctl &>/dev/null; then
        local recent_ssh_logs=$(journalctl -u ssh -u sshd --since "1 hour ago" --no-pager 2>/dev/null | wc -l || echo "0")
        add_finding "info" "journalctl_ssh" "$recent_ssh_logs entries" "logging" \
            "SSH journal entries in last hour: $recent_ssh_logs"
    fi

    if [[ -f /var/log/auth.log ]]; then
        add_finding "pass" "auth_log" "exists" "exists" "Auth log file exists at /var/log/auth.log"
    elif [[ -f /var/log/secure ]]; then
        add_finding "pass" "auth_log" "exists" "exists" "Auth log file exists at /var/log/secure"
    else
        add_finding "medium" "auth_log" "not found" "exists" \
            "No standard auth log file found"
    fi
}

check_crypto_keys() {
    log_info "Checking SSH host key types..."
    for keytype in rsa ecdsa ed25519; do
        local key_file="/etc/ssh/ssh_host_${keytype}_key"
        if [[ -f "$key_file" ]]; then
            if [[ "$keytype" == "rsa" ]]; then
                local bits=$(ssh-keygen -l -f "${key_file}.pub" 2>/dev/null | awk '{print $1}' || echo "unknown")
                if [[ "$bits" != "unknown" && "$bits" -lt 3072 ]]; then
                    add_finding "medium" "host_key_${keytype}" "${bits} bits" ">=3072 bits" \
                        "RSA host key is $bits bits (recommend >=3072)"
                else
                    add_finding "pass" "host_key_${keytype}" "${bits} bits" ">=3072 bits" \
                        "RSA host key strength: $bits bits"
                fi
            else
                add_finding "pass" "host_key_${keytype}" "present" "present" \
                    "${keytype} host key is available"
            fi
        fi
    done

    if [[ ! -f "/etc/ssh/ssh_host_ed25519_key" ]]; then
        add_finding "medium" "host_key_ed25519" "missing" "present" \
            "Ed25519 host key not found - recommended for modern SSH"
    fi
}

# ============================================================================
# Main
# ============================================================================
main() {
    echo ""
    echo "================================================================"
    echo "  ACHF - System Configuration Scanner"
    echo "  Time: $(date)"
    echo "================================================================"
    echo ""

    check_ssh_service
    check_ssh_version
    check_firewall_status
    check_fail2ban
    check_listening_ports
    check_password_policy
    check_authorized_keys_command
    check_system_logging
    check_crypto_keys

    # Build JSON
    local findings_json=""
    for i in "${!FINDINGS[@]}"; do
        [[ $i -gt 0 ]] && findings_json="${findings_json},"
        findings_json="${findings_json}${FINDINGS[$i]}"
    done

    cat > "$REPORT_FILE" << EOF
{
    "scan_type": "system_configuration",
    "timestamp": "$(date -u +"%Y-%m-%dT%H:%M:%SZ")",
    "hostname": "$(hostname)",
    "os": "$(cat /etc/os-release 2>/dev/null | grep PRETTY_NAME | cut -d'"' -f2 || echo 'unknown')",
    "kernel": "$(uname -r)",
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
    echo "  System Scan Summary"
    echo "  Critical/High: $VULN_COUNT | Warnings: $WARN_COUNT | Passed: $PASS_COUNT"
    echo "  Report: $REPORT_FILE"
    echo "================================================================"

    echo "$REPORT_FILE"
}

main "$@"
