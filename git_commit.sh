#!/usr/bin/env bash
# ============================================================================
# ACHF - Git-based Version Control for Configuration Changes
# Commits config changes and patches to local Git repository
# ============================================================================

set -euo pipefail

CYAN='\033[0;36m'
GREEN='\033[0;32m'
YELLOW='\033[1;33m'
NC='\033[0m'

PROJECT_DIR="$(cd "$(dirname "$0")/.." && pwd)"
REPO_DIR="${PROJECT_DIR}/data"
AUDIT_LOGGER="${PROJECT_DIR}/bash/audit_logger.sh"

log_info() { echo -e "${CYAN}[GIT]${NC} $1"; }
log_pass() { echo -e "${GREEN}[GIT]${NC} $1"; }
log_warn() { echo -e "${YELLOW}[GIT]${NC} $1"; }

# ============================================================================
# Git Operations
# ============================================================================

init_repo() {
    if [[ ! -d "${REPO_DIR}/.git" ]]; then
        log_info "Initializing Git repository in ${REPO_DIR}..."
        cd "$REPO_DIR"
        git init -q
        git config user.email "achf@localhost"
        git config user.name "ACHF System"

        # Create .gitignore
        cat > .gitignore << 'EOF'
*.tmp
*.swp
__pycache__/
*.pyc
EOF

        git add .gitignore
        git commit -q -m "Initial ACHF repository setup"
        log_pass "Git repository initialized"
    fi
}

# Commit all current changes
commit_changes() {
    local message="${1:-ACHF automated commit}"
    local tag="${2:-}"

    cd "$REPO_DIR"
    init_repo

    # Stage all changes
    git add -A 2>/dev/null || true

    # Check if there are changes to commit
    if git diff --cached --quiet 2>/dev/null; then
        log_warn "No changes to commit"
        return 0
    fi

    # Commit
    local commit_hash=$(git commit -q -m "$message" 2>/dev/null && git rev-parse --short HEAD)

    if [[ -n "$commit_hash" ]]; then
        log_pass "Committed: $commit_hash - $message"

        # Tag if specified
        if [[ -n "$tag" ]]; then
            git tag "$tag" 2>/dev/null || true
            log_info "Tagged as: $tag"
        fi

        # Log to audit
        if [[ -x "$AUDIT_LOGGER" ]]; then
            bash "$AUDIT_LOGGER" log-commit "$commit_hash" "$message" 2>/dev/null || true
        fi

        echo "$commit_hash"
    else
        log_warn "Commit failed or no changes"
    fi
}

# Commit a specific patch
commit_patch() {
    local patch_file="$1"
    local patch_id="${2:-unknown}"
    local description="${3:-Patch applied}"

    cd "$REPO_DIR"
    init_repo

    # Copy patch to patches dir if not already there
    if [[ -f "$patch_file" ]]; then
        local dest="${REPO_DIR}/patches/$(basename "$patch_file")"
        mkdir -p "${REPO_DIR}/patches"
        cp "$patch_file" "$dest" 2>/dev/null || true
    fi

    commit_changes "PATCH-${patch_id}: ${description}" "patch-${patch_id}-$(date +%Y%m%d%H%M%S)"
}

# Commit a scan result
commit_scan() {
    local scan_file="$1"
    local scan_type="${2:-unknown}"

    cd "$REPO_DIR"
    init_repo

    commit_changes "SCAN-${scan_type}: Results captured at $(date -u +%Y-%m-%dT%H:%M:%SZ)"
}

# Show recent history
show_history() {
    local count="${1:-10}"

    cd "$REPO_DIR"
    init_repo

    echo ""
    echo "Recent ACHF Configuration History:"
    echo "==================================="
    git log --oneline -n "$count" --format="%h  %ai  %s" 2>/dev/null || echo "No history yet"
    echo ""
}

# Create a snapshot (tag current state)
create_snapshot() {
    local label="${1:-snapshot}"

    cd "$REPO_DIR"
    init_repo

    local tag_name="${label}-$(date +%Y%m%d_%H%M%S)"
    commit_changes "Snapshot: $label"
    git tag "$tag_name" 2>/dev/null || true
    log_pass "Snapshot created: $tag_name"
    echo "$tag_name"
}

# Rollback to a specific commit/tag
rollback_to() {
    local target="$1"

    cd "$REPO_DIR"

    log_warn "Rolling back to: $target"

    # Create backup of current state first
    create_snapshot "pre-rollback"

    # Perform rollback
    git checkout "$target" -- . 2>/dev/null
    commit_changes "ROLLBACK to $target"

    if [[ -x "$AUDIT_LOGGER" ]]; then
        bash "$AUDIT_LOGGER" log-rollback "$target" "Manual rollback requested" 2>/dev/null || true
    fi

    log_pass "Rolled back to: $target"
}

# Diff between current and previous state
show_diff() {
    cd "$REPO_DIR"
    init_repo

    git diff HEAD~1 2>/dev/null || echo "No previous commit to diff against"
}

# ============================================================================
# CLI
# ============================================================================

usage() {
    cat << EOF
ACHF Git Version Control

Usage: $(basename "$0") <command> [options]

Commands:
  init                     Initialize Git repository
  commit <message> [tag]   Commit all changes
  commit-patch <file> <id> Commit a specific patch
  commit-scan <file> <type> Commit scan results
  history [count]          Show recent history
  snapshot [label]         Create a tagged snapshot
  rollback <target>        Rollback to commit/tag
  diff                     Show diff from last commit

EOF
}

main() {
    local command="${1:-}"
    shift || true

    case "$command" in
        init)          init_repo ;;
        commit)        commit_changes "$@" ;;
        commit-patch)  commit_patch "$@" ;;
        commit-scan)   commit_scan "$@" ;;
        history)       show_history "$@" ;;
        snapshot)      create_snapshot "$@" ;;
        rollback)      rollback_to "$@" ;;
        diff)          show_diff ;;
        help|--help|-h) usage ;;
        *)
            if [[ -n "$command" ]]; then
                commit_changes "$command $*"
            else
                usage
            fi
            ;;
    esac
}

main "$@"
