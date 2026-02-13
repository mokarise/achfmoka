#!/bin/bash
# ACHF Automated SSH Hardening Patch
# Generated: 2026-02-13T02:33:31.520842+00:00
# Method: Template-based (no LLM)

set -euo pipefail

SSHD_CONFIG="/etc/ssh/sshd_config"
BACKUP="${SSHD_CONFIG}.bak.$(date +%Y%m%d%H%M%S)"

# Create backup
cp "$SSHD_CONFIG" "$BACKUP"
echo "Backup created: $BACKUP"

# [SSH-001] Disable root login
if grep -q "^PermitRootLogin" "$SSHD_CONFIG"; then
    sed -i "s/^PermitRootLogin.*/PermitRootLogin no/" "$SSHD_CONFIG"
else
    echo "PermitRootLogin no" >> "$SSHD_CONFIG"
fi

# [SSH-002] Disable password authentication
if grep -q "^PasswordAuthentication" "$SSHD_CONFIG"; then
    sed -i "s/^PasswordAuthentication.*/PasswordAuthentication no/" "$SSHD_CONFIG"
else
    echo "PasswordAuthentication no" >> "$SSHD_CONFIG"
fi

# [SSH-005] Disable X11 forwarding
if grep -q "^X11Forwarding" "$SSHD_CONFIG"; then
    sed -i "s/^X11Forwarding.*/X11Forwarding no/" "$SSHD_CONFIG"
else
    echo "X11Forwarding no" >> "$SSHD_CONFIG"
fi

# [SSH-006] Limit authentication attempts
if grep -q "^MaxAuthTries" "$SSHD_CONFIG"; then
    sed -i "s/^MaxAuthTries.*/MaxAuthTries 3/" "$SSHD_CONFIG"
else
    echo "MaxAuthTries 3" >> "$SSHD_CONFIG"
fi

# [SSH-007] Set idle session timeout
if grep -q "^ClientAliveInterval" "$SSHD_CONFIG"; then
    sed -i "s/^ClientAliveInterval.*/ClientAliveInterval 300/" "$SSHD_CONFIG"
else
    echo "ClientAliveInterval 300" >> "$SSHD_CONFIG"
fi

# [SSH-008] Set alive count max
if grep -q "^ClientAliveCountMax" "$SSHD_CONFIG"; then
    sed -i "s/^ClientAliveCountMax.*/ClientAliveCountMax 3/" "$SSHD_CONFIG"
else
    echo "ClientAliveCountMax 3" >> "$SSHD_CONFIG"
fi

# [SSH-009] Reduce login grace time
if grep -q "^LoginGraceTime" "$SSHD_CONFIG"; then
    sed -i "s/^LoginGraceTime.*/LoginGraceTime 60/" "$SSHD_CONFIG"
else
    echo "LoginGraceTime 60" >> "$SSHD_CONFIG"
fi

# [SSH-011] Disable agent forwarding
if grep -q "^AllowAgentForwarding" "$SSHD_CONFIG"; then
    sed -i "s/^AllowAgentForwarding.*/AllowAgentForwarding no/" "$SSHD_CONFIG"
else
    echo "AllowAgentForwarding no" >> "$SSHD_CONFIG"
fi

# [SSH-012] Disable TCP forwarding
if grep -q "^AllowTcpForwarding" "$SSHD_CONFIG"; then
    sed -i "s/^AllowTcpForwarding.*/AllowTcpForwarding no/" "$SSHD_CONFIG"
else
    echo "AllowTcpForwarding no" >> "$SSHD_CONFIG"
fi

# [SSH-013] Increase log verbosity
if grep -q "^LogLevel" "$SSHD_CONFIG"; then
    sed -i "s/^LogLevel.*/LogLevel VERBOSE/" "$SSHD_CONFIG"
else
    echo "LogLevel VERBOSE" >> "$SSHD_CONFIG"
fi

# [SSH-014] Set strong ciphers
if grep -q "^Ciphers" "$SSHD_CONFIG"; then
    sed -i "s/^Ciphers.*/Ciphers chacha20-poly1305@openssh.com,aes256-gcm@openssh.com,aes128-gcm@openssh.com,aes256-ctr,aes192-ctr,aes128-ctr/" "$SSHD_CONFIG"
else
    echo "Ciphers chacha20-poly1305@openssh.com,aes256-gcm@openssh.com,aes128-gcm@openssh.com,aes256-ctr,aes192-ctr,aes128-ctr" >> "$SSHD_CONFIG"
fi

# [SSH-015] Set strong MAC algorithms
if grep -q "^MACs" "$SSHD_CONFIG"; then
    sed -i "s/^MACs.*/MACs hmac-sha2-512-etm@openssh.com,hmac-sha2-256-etm@openssh.com,hmac-sha2-512,hmac-sha2-256/" "$SSHD_CONFIG"
else
    echo "MACs hmac-sha2-512-etm@openssh.com,hmac-sha2-256-etm@openssh.com,hmac-sha2-512,hmac-sha2-256" >> "$SSHD_CONFIG"
fi

# [SSH-016] Set strong key exchange algorithms
if grep -q "^KexAlgorithms" "$SSHD_CONFIG"; then
    sed -i "s/^KexAlgorithms.*/KexAlgorithms curve25519-sha256,curve25519-sha256@libssh.org,diffie-hellman-group16-sha512,diffie-hellman-group18-sha512/" "$SSHD_CONFIG"
else
    echo "KexAlgorithms curve25519-sha256,curve25519-sha256@libssh.org,diffie-hellman-group16-sha512,diffie-hellman-group18-sha512" >> "$SSHD_CONFIG"
fi

# [SSH-017] Set SSH warning banner
if grep -q "^Banner" "$SSHD_CONFIG"; then
    sed -i "s/^Banner.*/Banner /etc/ssh/banner/" "$SSHD_CONFIG"
else
    echo "Banner /etc/ssh/banner" >> "$SSHD_CONFIG"
fi

echo "ACHF patch applied successfully"