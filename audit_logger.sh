#!/usr/bin/env bash
# ============================================================================
# ACHF - Audit Logger
# Writes structured JSON audit log entries for all framework actions
# File-based storage (no database)
# ============================================================================

set -euo pipefail

PROJECT_DIR="$(cd "$(dirname "$0")/.." && pwd)"
AUDIT_DIR="${PROJECT_DIR}/data/audit_logs"
TIMESTAMP=$(date +"%Y%m%d_%H%M%S")
LOG_DATE=$(date +"%Y-%m-%d")
AUDIT_FILE="${AUDIT_DIR}/audit_${LOG_DATE}.jsonl"

mkdir -p "$AUDIT_DIR"

# ============================================================================
# Audit Log Functions
# ============================================================================

# Write a single audit entry (JSONL format - one JSON per line)
write_audit_entry() {
    local action_type="$1"
    local status="$2"
    local details="$3"
    local user="${4:-$(whoami)}"
    local component="${5:-system}"
    local severity="${6:-info}"
    local related_patch="${7:-null}"

    local entry_id="ACHF-$(date +%s)-$$-$RANDOM"

    local entry=$(cat << EOF
{"entry_id":"${entry_id}","timestamp":"$(date -u +"%Y-%m-%dT%H:%M:%SZ")","action_type":"${action_type}","status":"${status}","severity":"${severity}","component":"${component}","user":"${user}","hostname":"$(hostname)","details":"${details}","related_patch_id":${related_patch}}
EOF
    )

    echo "$entry" >> "$AUDIT_FILE"
    echo "$entry_id"
}

# Log a scan event
log_scan() {
    local scan_type="$1"
    local result_file="$2"
    local findings_count="${3:-0}"

    write_audit_entry \
        "scan" \
        "completed" \
        "Scan type: ${scan_type}, Results: ${result_file}, Findings: ${findings_count}" \
        "$(whoami)" \
        "scanner" \
        "info"
}

# Log a patch generation event
log_patch_generated() {
    local patch_id="$1"
    local vuln_id="$2"
    local patch_file="$3"

    write_audit_entry \
        "patch_generated" \
        "created" \
        "Patch ${patch_id} generated for vulnerability ${vuln_id}, File: ${patch_file}" \
        "$(whoami)" \
        "patch_generator" \
        "info" \
        "\"${patch_id}\""
}

# Log a validation event
log_validation() {
    local patch_id="$1"
    local result="$2"
    local test_count="$3"

    local severity="info"
    [[ "$result" == "fail" ]] && severity="warning"

    write_audit_entry \
        "validation" \
        "$result" \
        "Patch ${patch_id} validation: ${result}, Tests run: ${test_count}" \
        "$(whoami)" \
        "validator" \
        "$severity" \
        "\"${patch_id}\""
}

# Log a patch application event
log_patch_applied() {
    local patch_id="$1"
    local target="$2"
    local result="$3"

    write_audit_entry \
        "patch_applied" \
        "$result" \
        "Patch ${patch_id} applied to ${target}" \
        "$(whoami)" \
        "deployment" \
        "warning" \
        "\"${patch_id}\""
}

# Log a rollback event
log_rollback() {
    local patch_id="$1"
    local reason="$2"

    write_audit_entry \
        "rollback" \
        "completed" \
        "Rolled back patch ${patch_id}: ${reason}" \
        "$(whoami)" \
        "deployment" \
        "critical" \
        "\"${patch_id}\""
}

# Log a commit/version control event
log_commit() {
    local commit_hash="$1"
    local message="$2"

    write_audit_entry \
        "git_commit" \
        "completed" \
        "Commit: ${commit_hash} - ${message}" \
        "$(whoami)" \
        "version_control" \
        "info"
}

# Log a pipeline event
log_pipeline() {
    local stage="$1"
    local status="$2"
    local message="$3"

    write_audit_entry \
        "pipeline_${stage}" \
        "$status" \
        "$message" \
        "$(whoami)" \
        "orchestrator" \
        "info"
}

# ============================================================================
# Query Functions
# ============================================================================

# Get recent audit entries
get_recent_entries() {
    local count="${1:-20}"
    local filter="${2:-}"

    if [[ -f "$AUDIT_FILE" ]]; then
        if [[ -n "$filter" ]]; then
            grep "$filter" "$AUDIT_FILE" | tail -n "$count"
        else
            tail -n "$count" "$AUDIT_FILE"
        fi
    else
        echo "[]"
    fi
}

# Get audit summary for today
get_daily_summary() {
    if [[ -f "$AUDIT_FILE" ]]; then
        local total=$(wc -l < "$AUDIT_FILE")
        local scans=$(grep -c '"action_type":"scan"' "$AUDIT_FILE" 2>/dev/null || echo 0)
        local patches=$(grep -c '"action_type":"patch_generated"' "$AUDIT_FILE" 2>/dev/null || echo 0)
        local validations=$(grep -c '"action_type":"validation"' "$AUDIT_FILE" 2>/dev/null || echo 0)
        local deployments=$(grep -c '"action_type":"patch_applied"' "$AUDIT_FILE" 2>/dev/null || echo 0)
        local rollbacks=$(grep -c '"action_type":"rollback"' "$AUDIT_FILE" 2>/dev/null || echo 0)

        cat << EOF
{
    "date": "$LOG_DATE",
    "total_entries": $total,
    "breakdown": {
        "scans": $scans,
        "patches_generated": $patches,
        "validations": $validations,
        "deployments": $deployments,
        "rollbacks": $rollbacks
    }
}
EOF
    else
        echo '{"date":"'$LOG_DATE'","total_entries":0}'
    fi
}

# Get all audit log files
list_audit_files() {
    find "$AUDIT_DIR" -name "audit_*.jsonl" -type f | sort -r
}

# ============================================================================
# CLI Interface
# ============================================================================

usage() {
    cat << EOF
ACHF Audit Logger

Usage: $(basename "$0") <command> [options]

Commands:
  log-scan <type> <result_file> [findings_count]
  log-patch <patch_id> <vuln_id> <patch_file>
  log-validation <patch_id> <result> <test_count>
  log-applied <patch_id> <target> <result>
  log-rollback <patch_id> <reason>
  log-commit <hash> <message>
  log-pipeline <stage> <status> <message>
  recent [count] [filter]
  summary
  list-files

EOF
}

main() {
    local command="${1:-}"
    shift || true

    case "$command" in
        log-scan)        log_scan "$@" ;;
        log-patch)       log_patch_generated "$@" ;;
        log-validation)  log_validation "$@" ;;
        log-applied)     log_patch_applied "$@" ;;
        log-rollback)    log_rollback "$@" ;;
        log-commit)      log_commit "$@" ;;
        log-pipeline)    log_pipeline "$@" ;;
        recent)          get_recent_entries "$@" ;;
        summary)         get_daily_summary ;;
        list-files)      list_audit_files ;;
        help|--help|-h)  usage ;;
        *)
            # If called with no args or unknown command, write a generic entry
            if [[ -n "$command" ]]; then
                write_audit_entry "generic" "info" "$command $*"
            else
                usage
            fi
            ;;
    esac
}

main "$@"
