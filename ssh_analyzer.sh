#!/usr/bin/env bash
# ============================================================================
# ACHF - SSH Configuration Analyzer
# Scans SSH daemon configuration for security weaknesses and misconfigurations
# Part of the Automated Configuration Hardening Framework
# ============================================================================

set -euo pipefail

# Colors
RED='\033[0;31m'
YELLOW='\033[1;33m'
GREEN='\033[0;32m'
CYAN='\033[0;36m'
NC='\033[0m'

# Default paths
SSHD_CONFIG="${1:-/etc/ssh/sshd_config}"
OUTPUT_DIR="${2:-$(dirname "$0")/../data/snapshots}"
TIMESTAMP=$(date +"%Y%m%d_%H%M%S")
REPORT_FILE="${OUTPUT_DIR}/ssh_scan_${TIMESTAMP}.json"

mkdir -p "$OUTPUT_DIR"

# ============================================================================
# Logging helpers
# ============================================================================
log_info()  { echo -e "${CYAN}[INFO]${NC} $1"; }
log_warn()  { echo -e "${YELLOW}[WARN]${NC} $1"; }
log_crit()  { echo -e "${RED}[CRIT]${NC} $1"; }
log_pass()  { echo -e "${GREEN}[PASS]${NC} $1"; }

# ============================================================================
# SSH Parameter Extraction
# ============================================================================
get_ssh_param() {
    local param="$1"
    local default="${2:-}"
    local value

    if [[ -f "$SSHD_CONFIG" ]]; then
        value=$(grep -i "^[[:space:]]*${param}" "$SSHD_CONFIG" 2>/dev/null | tail -1 | awk '{print $2}')
    fi

    echo "${value:-$default}"
}

get_all_ssh_params() {
    if [[ -f "$SSHD_CONFIG" ]]; then
        grep -v '^#' "$SSHD_CONFIG" 2>/dev/null | grep -v '^[[:space:]]*$' | sort
    fi
}

# ============================================================================
# Vulnerability Checks
# ============================================================================
declare -a VULNERABILITIES=()
declare -a FINDINGS=()
VULN_COUNT=0
WARN_COUNT=0
PASS_COUNT=0

add_finding() {
    local severity="$1"
    local param="$2"
    local current="$3"
    local expected="$4"
    local description="$5"
    local category="${6:-ssh_config}"

    FINDINGS+=("{\"severity\":\"${severity}\",\"parameter\":\"${param}\",\"current_value\":\"${current}\",\"expected_value\":\"${expected}\",\"description\":\"${description}\",\"category\":\"${category}\"}")

    case "$severity" in
        critical|high) ((VULN_COUNT++)) || true; log_crit "$description" ;;
        medium)        ((WARN_COUNT++)) || true; log_warn "$description" ;;
        *)             ((PASS_COUNT++)) || true; log_pass "$description" ;;
    esac
}

# --- Check: Root Login ---
check_root_login() {
    local val=$(get_ssh_param "PermitRootLogin" "prohibit-password")
    if [[ "$val" == "yes" ]]; then
        add_finding "critical" "PermitRootLogin" "$val" "no" \
            "Root login is permitted - high risk of brute force attacks" "authentication"
    elif [[ "$val" == "no" ]]; then
        add_finding "pass" "PermitRootLogin" "$val" "no" \
            "Root login is correctly disabled" "authentication"
    else
        add_finding "medium" "PermitRootLogin" "$val" "no" \
            "Root login is set to '$val' - recommend setting to 'no'" "authentication"
    fi
}

# --- Check: Password Authentication ---
check_password_auth() {
    local val=$(get_ssh_param "PasswordAuthentication" "yes")
    if [[ "$val" == "yes" ]]; then
        add_finding "high" "PasswordAuthentication" "$val" "no" \
            "Password authentication enabled - prefer key-based auth" "authentication"
    else
        add_finding "pass" "PasswordAuthentication" "$val" "no" \
            "Password authentication is correctly disabled" "authentication"
    fi
}

# --- Check: Empty Passwords ---
check_empty_passwords() {
    local val=$(get_ssh_param "PermitEmptyPasswords" "no")
    if [[ "$val" == "yes" ]]; then
        add_finding "critical" "PermitEmptyPasswords" "$val" "no" \
            "Empty passwords are permitted - critical security risk" "authentication"
    else
        add_finding "pass" "PermitEmptyPasswords" "$val" "no" \
            "Empty passwords are correctly denied" "authentication"
    fi
}

# --- Check: Protocol Version ---
check_protocol_version() {
    local val=$(get_ssh_param "Protocol" "2")
    if [[ "$val" == "1" || "$val" == "1,2" ]]; then
        add_finding "critical" "Protocol" "$val" "2" \
            "SSH Protocol 1 is enabled - known cryptographic weaknesses" "cryptography"
    else
        add_finding "pass" "Protocol" "$val" "2" \
            "SSH Protocol version is acceptable" "cryptography"
    fi
}

# --- Check: X11 Forwarding ---
check_x11_forwarding() {
    local val=$(get_ssh_param "X11Forwarding" "no")
    if [[ "$val" == "yes" ]]; then
        add_finding "medium" "X11Forwarding" "$val" "no" \
            "X11 forwarding enabled - potential attack vector" "network"
    else
        add_finding "pass" "X11Forwarding" "$val" "no" \
            "X11 forwarding is correctly disabled" "network"
    fi
}

# --- Check: Max Auth Tries ---
check_max_auth_tries() {
    local val=$(get_ssh_param "MaxAuthTries" "6")
    if [[ "$val" -gt 4 ]]; then
        add_finding "medium" "MaxAuthTries" "$val" "3" \
            "MaxAuthTries is $val - recommend 3 to limit brute force" "authentication"
    else
        add_finding "pass" "MaxAuthTries" "$val" "3" \
            "MaxAuthTries is set to a secure value" "authentication"
    fi
}

# --- Check: Login Grace Time ---
check_login_grace_time() {
    local val=$(get_ssh_param "LoginGraceTime" "120")
    # Remove trailing 's' or 'm' if present
    val="${val%s}"
    val="${val%m}"
    if [[ "$val" -gt 60 ]]; then
        add_finding "medium" "LoginGraceTime" "${val}s" "60s" \
            "LoginGraceTime is ${val}s - recommend 60s or less" "authentication"
    else
        add_finding "pass" "LoginGraceTime" "${val}s" "60s" \
            "LoginGraceTime is acceptable" "authentication"
    fi
}

# --- Check: ClientAliveInterval ---
check_client_alive() {
    local val=$(get_ssh_param "ClientAliveInterval" "0")
    if [[ "$val" == "0" ]]; then
        add_finding "medium" "ClientAliveInterval" "$val" "300" \
            "ClientAliveInterval not set - idle sessions remain open indefinitely" "network"
    else
        add_finding "pass" "ClientAliveInterval" "$val" "300" \
            "ClientAliveInterval is configured" "network"
    fi
}

# --- Check: StrictModes ---
check_strict_modes() {
    local val=$(get_ssh_param "StrictModes" "yes")
    if [[ "$val" == "no" ]]; then
        add_finding "high" "StrictModes" "$val" "yes" \
            "StrictModes disabled - SSH won't check file permissions" "permissions"
    else
        add_finding "pass" "StrictModes" "$val" "yes" \
            "StrictModes is correctly enabled" "permissions"
    fi
}

# --- Check: AllowAgentForwarding ---
check_agent_forwarding() {
    local val=$(get_ssh_param "AllowAgentForwarding" "yes")
    if [[ "$val" == "yes" ]]; then
        add_finding "medium" "AllowAgentForwarding" "$val" "no" \
            "Agent forwarding enabled - potential pivot point for attackers" "network"
    else
        add_finding "pass" "AllowAgentForwarding" "$val" "no" \
            "Agent forwarding is correctly disabled" "network"
    fi
}

# --- Check: TCP Forwarding ---
check_tcp_forwarding() {
    local val=$(get_ssh_param "AllowTcpForwarding" "yes")
    if [[ "$val" == "yes" ]]; then
        add_finding "medium" "AllowTcpForwarding" "$val" "no" \
            "TCP forwarding enabled - can be used for tunneling" "network"
    else
        add_finding "pass" "AllowTcpForwarding" "$val" "no" \
            "TCP forwarding is correctly disabled" "network"
    fi
}

# --- Check: UsePAM ---
check_use_pam() {
    local val=$(get_ssh_param "UsePAM" "yes")
    add_finding "info" "UsePAM" "$val" "yes" \
        "PAM is $([ "$val" == "yes" ] && echo "enabled" || echo "disabled")" "authentication"
}

# --- Check: LogLevel ---
check_log_level() {
    local val=$(get_ssh_param "LogLevel" "INFO")
    if [[ "$val" == "QUIET" || "$val" == "FATAL" || "$val" == "ERROR" ]]; then
        add_finding "high" "LogLevel" "$val" "VERBOSE" \
            "LogLevel is '$val' - insufficient logging for audit trail" "audit"
    elif [[ "$val" == "INFO" ]]; then
        add_finding "medium" "LogLevel" "$val" "VERBOSE" \
            "LogLevel is INFO - recommend VERBOSE for better auditing" "audit"
    else
        add_finding "pass" "LogLevel" "$val" "VERBOSE" \
            "LogLevel is set to '$val' - good for auditing" "audit"
    fi
}

# --- Check: Banner ---
check_banner() {
    local val=$(get_ssh_param "Banner" "none")
    if [[ "$val" == "none" || -z "$val" ]]; then
        add_finding "low" "Banner" "none" "/etc/ssh/banner" \
            "No SSH banner configured - recommended for legal compliance" "compliance"
    else
        add_finding "pass" "Banner" "$val" "/etc/ssh/banner" \
            "SSH banner is configured" "compliance"
    fi
}

# --- Check: Ciphers ---
check_ciphers() {
    local val=$(get_ssh_param "Ciphers" "default")
    local weak_ciphers="3des-cbc|aes128-cbc|aes192-cbc|aes256-cbc|blowfish-cbc|cast128-cbc"

    if [[ "$val" != "default" ]] && echo "$val" | grep -qiE "$weak_ciphers"; then
        add_finding "high" "Ciphers" "$val" "chacha20-poly1305,aes256-gcm,aes128-gcm" \
            "Weak CBC ciphers detected in cipher list" "cryptography"
    elif [[ "$val" == "default" ]]; then
        add_finding "medium" "Ciphers" "system default" "chacha20-poly1305@openssh.com,aes256-gcm@openssh.com,aes128-gcm@openssh.com" \
            "Ciphers not explicitly set - recommend explicit strong ciphers" "cryptography"
    else
        add_finding "pass" "Ciphers" "$val" "strong-ciphers" \
            "Cipher configuration looks secure" "cryptography"
    fi
}

# --- Check: MACs ---
check_macs() {
    local val=$(get_ssh_param "MACs" "default")
    local weak_macs="hmac-md5|hmac-sha1[^-]|umac-64"

    if [[ "$val" != "default" ]] && echo "$val" | grep -qiE "$weak_macs"; then
        add_finding "high" "MACs" "$val" "hmac-sha2-512-etm,hmac-sha2-256-etm" \
            "Weak MAC algorithms detected" "cryptography"
    elif [[ "$val" == "default" ]]; then
        add_finding "medium" "MACs" "system default" "hmac-sha2-512-etm@openssh.com,hmac-sha2-256-etm@openssh.com" \
            "MACs not explicitly set - recommend explicit strong MACs" "cryptography"
    else
        add_finding "pass" "MACs" "$val" "strong-macs" \
            "MAC configuration looks secure" "cryptography"
    fi
}

# --- Check: KexAlgorithms ---
check_kex_algorithms() {
    local val=$(get_ssh_param "KexAlgorithms" "default")
    local weak_kex="diffie-hellman-group1-sha1|diffie-hellman-group14-sha1|diffie-hellman-group-exchange-sha1"

    if [[ "$val" != "default" ]] && echo "$val" | grep -qiE "$weak_kex"; then
        add_finding "high" "KexAlgorithms" "$val" "curve25519-sha256,diffie-hellman-group16-sha512" \
            "Weak key exchange algorithms detected" "cryptography"
    elif [[ "$val" == "default" ]]; then
        add_finding "medium" "KexAlgorithms" "system default" "curve25519-sha256@libssh.org,diffie-hellman-group16-sha512" \
            "KexAlgorithms not explicitly set" "cryptography"
    else
        add_finding "pass" "KexAlgorithms" "$val" "strong-kex" \
            "Key exchange algorithms look secure" "cryptography"
    fi
}

# ============================================================================
# Main Execution
# ============================================================================
main() {
    echo ""
    echo "================================================================"
    echo "  ACHF - SSH Configuration Analyzer"
    echo "  Scanning: $SSHD_CONFIG"
    echo "  Time:     $(date)"
    echo "================================================================"
    echo ""

    # Check if config file exists
    if [[ ! -f "$SSHD_CONFIG" ]]; then
        log_warn "SSH config file not found at $SSHD_CONFIG"
        log_info "Creating analysis based on default SSH settings..."

        # Generate a sample/default config for analysis
        cat > /tmp/achf_default_sshd_config << 'DEFAULTS'
# Default SSH configuration (no sshd_config found)
PermitRootLogin prohibit-password
PasswordAuthentication yes
PermitEmptyPasswords no
X11Forwarding yes
MaxAuthTries 6
LoginGraceTime 120
ClientAliveInterval 0
StrictModes yes
AllowAgentForwarding yes
AllowTcpForwarding yes
LogLevel INFO
UsePAM yes
DEFAULTS
        SSHD_CONFIG="/tmp/achf_default_sshd_config"
        log_info "Using default SSH parameters for analysis"
    fi

    # Capture raw config snapshot
    log_info "Capturing configuration snapshot..."
    local snapshot_file="${OUTPUT_DIR}/sshd_config_snapshot_${TIMESTAMP}.txt"
    cp "$SSHD_CONFIG" "$snapshot_file" 2>/dev/null || true

    # Run all checks
    log_info "Running security checks..."
    echo ""

    check_root_login
    check_password_auth
    check_empty_passwords
    check_protocol_version
    check_x11_forwarding
    check_max_auth_tries
    check_login_grace_time
    check_client_alive
    check_strict_modes
    check_agent_forwarding
    check_tcp_forwarding
    check_use_pam
    check_log_level
    check_banner
    check_ciphers
    check_macs
    check_kex_algorithms

    # Build JSON report
    echo ""
    log_info "Generating report..."

    local findings_json=""
    for i in "${!FINDINGS[@]}"; do
        if [[ $i -gt 0 ]]; then
            findings_json="${findings_json},"
        fi
        findings_json="${findings_json}${FINDINGS[$i]}"
    done

    cat > "$REPORT_FILE" << EOF
{
    "scan_type": "ssh_configuration",
    "timestamp": "$(date -u +"%Y-%m-%dT%H:%M:%SZ")",
    "target": "$SSHD_CONFIG",
    "hostname": "$(hostname)",
    "summary": {
        "critical_and_high": $VULN_COUNT,
        "warnings": $WARN_COUNT,
        "passed": $PASS_COUNT,
        "total_checks": $((VULN_COUNT + WARN_COUNT + PASS_COUNT))
    },
    "risk_score": $(echo "scale=2; ($VULN_COUNT * 10 + $WARN_COUNT * 3) / $((VULN_COUNT + WARN_COUNT + PASS_COUNT + 1)) * 10" | bc 2>/dev/null || echo "0"),
    "findings": [${findings_json}]
}
EOF

    echo ""
    echo "================================================================"
    echo "  Scan Summary"
    echo "  Critical/High: $VULN_COUNT | Warnings: $WARN_COUNT | Passed: $PASS_COUNT"
    echo "  Report: $REPORT_FILE"
    echo "================================================================"
    echo ""

    # Output the report path for pipeline consumption
    echo "$REPORT_FILE"
}

main "$@"
