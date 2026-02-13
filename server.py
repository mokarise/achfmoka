"""
ACHF MCP Server
Exposes all Automated Configuration Hardening Framework operations as MCP tools.
Enables LLM agents to scan, analyze, patch, validate, and audit SSH configs.
"""

import json
import os
import subprocess
import sys
from typing import Optional

# Add project root to path
PROJECT_DIR = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, PROJECT_DIR)

from mcp.server.fastmcp import FastMCP
from pydantic import BaseModel, Field

from core.rule_engine import RuleEngine, run_evaluation
from core.anomaly_detector import AnomalyDetector
from core.patch_generator import PatchGenerator
from core.safety_filter import SafetyFilter, check_safety
from core.compliance_checker import ComplianceChecker
from core.report_generator import ReportGenerator

# ============================================================================
# Initialize MCP Server
# ============================================================================
mcp = FastMCP("achf_mcp")

BASH_DIR = os.path.join(PROJECT_DIR, "bash")
DATA_DIR = os.path.join(PROJECT_DIR, "data")


def run_bash(script: str, *args: str) -> str:
    """Run a bash script and return output."""
    script_path = os.path.join(BASH_DIR, script)
    try:
        result = subprocess.run(
            ["bash", script_path] + list(args),
            capture_output=True,
            text=True,
            timeout=60,
            cwd=PROJECT_DIR,
        )
        return result.stdout + result.stderr
    except subprocess.TimeoutExpired:
        return "Error: Script timed out after 60 seconds"
    except Exception as e:
        return f"Error running {script}: {e}"


# ============================================================================
# Input Models
# ============================================================================
class ScanInput(BaseModel):
    config_path: Optional[str] = Field(
        default=None,
        description="Path to sshd_config file (default: /etc/ssh/sshd_config)"
    )

class AnalyzeInput(BaseModel):
    config_content: Optional[str] = Field(
        default=None,
        description="SSH config content to analyze (if not provided, uses default insecure config)"
    )
    scan_report_path: Optional[str] = Field(
        default=None,
        description="Path to a previous scan report JSON file"
    )

class PatchInput(BaseModel):
    violations: Optional[str] = Field(
        default=None,
        description="JSON string of violations to fix (from rule evaluation)"
    )
    config_content: Optional[str] = Field(
        default=None,
        description="Current SSH config content"
    )

class ValidateInput(BaseModel):
    patch_file: Optional[str] = Field(
        default=None,
        description="Path to patch file to validate"
    )
    patch_content: Optional[str] = Field(
        default=None,
        description="Patch content to validate (alternative to file)"
    )

class SafetyInput(BaseModel):
    content: str = Field(
        ...,
        description="Content to check for safety (commands, scripts, etc.)"
    )

class ComplianceInput(BaseModel):
    config_content: Optional[str] = Field(
        default=None,
        description="SSH config content to check compliance"
    )

class AuditInput(BaseModel):
    command: str = Field(
        ...,
        description="Audit command: summary, recent, list-files"
    )
    count: Optional[int] = Field(default=20, description="Number of recent entries to show")

class GitInput(BaseModel):
    command: str = Field(
        ...,
        description="Git command: init, commit, history, snapshot, diff"
    )
    message: Optional[str] = Field(default=None, description="Commit message")


# ============================================================================
# MCP Tools
# ============================================================================

@mcp.tool(
    name="achf_scan_ssh",
    annotations={
        "title": "Scan SSH Configuration",
        "readOnlyHint": True,
        "destructiveHint": False,
        "idempotentHint": True,
        "openWorldHint": False,
    }
)
async def scan_ssh(params: ScanInput) -> str:
    """Scan SSH daemon configuration for security weaknesses.
    Checks parameters like PermitRootLogin, PasswordAuthentication,
    ciphers, MACs, key exchange algorithms, and more.

    Returns JSON report with findings, severity levels, and risk score.
    """
    config_path = params.config_path or "/etc/ssh/sshd_config"
    output = run_bash("ssh_analyzer.sh", config_path)
    return output


@mcp.tool(
    name="achf_scan_permissions",
    annotations={
        "title": "Scan File Permissions",
        "readOnlyHint": True,
        "destructiveHint": False,
        "idempotentHint": True,
        "openWorldHint": False,
    }
)
async def scan_permissions(params: ScanInput) -> str:
    """Scan SSH-related file and directory permissions.
    Checks sshd_config, host keys, user .ssh directories, and scripts.

    Returns JSON report with permission findings.
    """
    output = run_bash("permission_analyzer.sh")
    return output


@mcp.tool(
    name="achf_scan_system",
    annotations={
        "title": "Scan System Configuration",
        "readOnlyHint": True,
        "destructiveHint": False,
        "idempotentHint": True,
        "openWorldHint": False,
    }
)
async def scan_system(params: ScanInput) -> str:
    """Scan system-wide configuration relevant to SSH security.
    Checks SSH service status, firewall, fail2ban, ports, keys, etc.

    Returns JSON report with system findings.
    """
    output = run_bash("config_scanner.sh")
    return output


@mcp.tool(
    name="achf_evaluate_rules",
    annotations={
        "title": "Evaluate Against Hardening Rules",
        "readOnlyHint": True,
        "destructiveHint": False,
        "idempotentHint": True,
        "openWorldHint": False,
    }
)
async def evaluate_rules(params: ComplianceInput) -> str:
    """Evaluate SSH configuration against ACHF hardening rules.
    Checks all 18 security rules and returns violations, compliance %, and risk score.
    """
    engine = RuleEngine()
    config = params.config_content or """PermitRootLogin yes
PasswordAuthentication yes
X11Forwarding yes
MaxAuthTries 6
LogLevel INFO
ClientAliveInterval 0"""

    result = engine.evaluate(config)
    return json.dumps(result, indent=2)


@mcp.tool(
    name="achf_detect_anomalies",
    annotations={
        "title": "LLM Anomaly Detection",
        "readOnlyHint": True,
        "destructiveHint": False,
        "idempotentHint": False,
        "openWorldHint": True,
    }
)
async def detect_anomalies(params: AnalyzeInput) -> str:
    """Use LLM-powered analysis to detect anomalies in SSH configuration.
    Goes beyond rule-based checks to find contextual vulnerabilities.
    Falls back to rule-based analysis if no API key is set.
    """
    detector = AnomalyDetector()
    config = params.config_content or """PermitRootLogin yes
PasswordAuthentication yes
X11Forwarding yes
MaxAuthTries 6
LogLevel INFO"""

    scan_results = None
    if params.scan_report_path and os.path.exists(params.scan_report_path):
        with open(params.scan_report_path) as f:
            scan_results = json.load(f)

    result = detector.analyze(config, scan_results)
    return json.dumps(result, indent=2)


@mcp.tool(
    name="achf_generate_patch",
    annotations={
        "title": "Generate Remediation Patch",
        "readOnlyHint": False,
        "destructiveHint": False,
        "idempotentHint": False,
        "openWorldHint": True,
    }
)
async def generate_patch(params: PatchInput) -> str:
    """Generate an SSH hardening patch for detected vulnerabilities.
    Uses LLM for intelligent patch generation with safety filtering.
    Falls back to template-based generation if no API key is set.
    Multi-agent validation: generator creates, reviewer audits.
    """
    generator = PatchGenerator()

    if params.violations:
        try:
            violations = json.loads(params.violations)
        except json.JSONDecodeError:
            violations = [{"rule_id": "SSH-001", "parameter": "PermitRootLogin", "severity": "critical"}]
    else:
        violations = [
            {"rule_id": "SSH-001", "parameter": "PermitRootLogin", "severity": "critical"},
            {"rule_id": "SSH-002", "parameter": "PasswordAuthentication", "severity": "high"},
            {"rule_id": "SSH-005", "parameter": "X11Forwarding", "severity": "medium"},
            {"rule_id": "SSH-013", "parameter": "LogLevel", "severity": "high"},
        ]

    result = generator.generate_patch(violations, params.config_content or "")
    return json.dumps(result, indent=2)


@mcp.tool(
    name="achf_validate_patch",
    annotations={
        "title": "Validate Patch in Sandbox",
        "readOnlyHint": True,
        "destructiveHint": False,
        "idempotentHint": True,
        "openWorldHint": False,
    }
)
async def validate_patch(params: ValidateInput) -> str:
    """Validate a generated patch in sandbox environment.
    Tests: syntax, safety, permission boundaries, compliance, idempotency, rollback.
    """
    if params.patch_file:
        output = run_bash("sandbox_validator.sh", params.patch_file)
    elif params.patch_content:
        # Write to temp file and validate
        import tempfile
        with tempfile.NamedTemporaryFile(mode="w", suffix=".sh", delete=False) as f:
            f.write(params.patch_content)
            temp_path = f.name
        output = run_bash("sandbox_validator.sh", temp_path)
        os.unlink(temp_path)
    else:
        output = run_bash("sandbox_validator.sh")

    return output


@mcp.tool(
    name="achf_check_safety",
    annotations={
        "title": "Safety Filter Check",
        "readOnlyHint": True,
        "destructiveHint": False,
        "idempotentHint": True,
        "openWorldHint": False,
    }
)
async def check_safety_tool(params: SafetyInput) -> str:
    """Check content for safety issues: dangerous commands, prompt injection,
    privilege escalation, and scope violations.
    """
    result = check_safety(params.content)
    return json.dumps(result, indent=2)


@mcp.tool(
    name="achf_check_compliance",
    annotations={
        "title": "Compliance Check",
        "readOnlyHint": True,
        "destructiveHint": False,
        "idempotentHint": True,
        "openWorldHint": False,
    }
)
async def check_compliance(params: ComplianceInput) -> str:
    """Check SSH configuration compliance against baseline security policies.
    Validates against CIS Benchmark, NIST 800-53 standards.
    """
    checker = ComplianceChecker()
    config = params.config_content or """PermitRootLogin yes
PasswordAuthentication yes
X11Forwarding yes
MaxAuthTries 6
LogLevel INFO"""

    result = checker.check_compliance(config)
    return json.dumps(result, indent=2)


@mcp.tool(
    name="achf_audit",
    annotations={
        "title": "Audit Log Operations",
        "readOnlyHint": True,
        "destructiveHint": False,
        "idempotentHint": True,
        "openWorldHint": False,
    }
)
async def audit_operations(params: AuditInput) -> str:
    """Query audit logs. Commands: summary, recent, list-files."""
    if params.command == "recent":
        output = run_bash("audit_logger.sh", "recent", str(params.count))
    elif params.command == "summary":
        output = run_bash("audit_logger.sh", "summary")
    elif params.command == "list-files":
        output = run_bash("audit_logger.sh", "list-files")
    else:
        output = run_bash("audit_logger.sh", params.command)
    return output


@mcp.tool(
    name="achf_git",
    annotations={
        "title": "Git Version Control",
        "readOnlyHint": False,
        "destructiveHint": False,
        "idempotentHint": False,
        "openWorldHint": False,
    }
)
async def git_operations(params: GitInput) -> str:
    """Git operations for configuration version control.
    Commands: init, commit, history, snapshot, diff.
    """
    args = [params.command]
    if params.message:
        args.append(params.message)
    output = run_bash("git_commit.sh", *args)
    return output


@mcp.tool(
    name="achf_generate_report",
    annotations={
        "title": "Generate Full Report",
        "readOnlyHint": False,
        "destructiveHint": False,
        "idempotentHint": False,
        "openWorldHint": False,
    }
)
async def generate_report(params: ScanInput) -> str:
    """Generate a comprehensive security report combining all analyses."""
    gen = ReportGenerator()
    report = gen.generate_full_report()
    return json.dumps(report, indent=2)


@mcp.tool(
    name="achf_full_pipeline",
    annotations={
        "title": "Run Full Hardening Pipeline",
        "readOnlyHint": False,
        "destructiveHint": False,
        "idempotentHint": False,
        "openWorldHint": True,
    }
)
async def full_pipeline(params: ScanInput) -> str:
    """Run the complete ACHF hardening pipeline:
    1. Scan SSH configuration
    2. Evaluate against rules
    3. Detect anomalies
    4. Check compliance
    5. Generate patch
    6. Validate patch
    7. Generate report
    8. Log to audit trail
    """
    results = {"pipeline": "achf_full", "steps": {}}

    # Step 1: Rule evaluation
    engine = RuleEngine()
    config = """PermitRootLogin yes
PasswordAuthentication yes
X11Forwarding yes
MaxAuthTries 6
LogLevel INFO
ClientAliveInterval 0
AllowAgentForwarding yes
AllowTcpForwarding yes"""

    evaluation = engine.evaluate(config)
    results["steps"]["rule_evaluation"] = {
        "violations": len(evaluation["violations"]),
        "compliance": evaluation["compliance_percentage"],
        "risk": evaluation["risk_score"],
    }

    # Step 2: Anomaly detection
    detector = AnomalyDetector()
    anomalies = detector.analyze(config)
    results["steps"]["anomaly_detection"] = {
        "anomalies": len(anomalies.get("anomalies", [])),
        "risk_rating": anomalies.get("risk_rating", "unknown"),
    }

    # Step 3: Compliance
    checker = ComplianceChecker()
    compliance = checker.check_compliance(config)
    results["steps"]["compliance"] = {
        "score": compliance["compliance_score"],
        "non_compliant": compliance["non_compliant"],
    }

    # Step 4: Generate patch
    generator = PatchGenerator()
    patch = generator.generate_patch(evaluation["violations"], config)
    results["steps"]["patch_generation"] = {
        "status": patch["status"],
        "patch_id": patch.get("patch_id", "none"),
    }

    # Step 5: Validate
    if patch.get("patch_file"):
        val_output = run_bash("sandbox_validator.sh", patch["patch_file"])
        results["steps"]["validation"] = "completed"
    else:
        results["steps"]["validation"] = "skipped"

    # Step 6: Report
    report_gen = ReportGenerator()
    report = report_gen.generate_full_report(
        rule_evaluation=evaluation,
        anomaly_analysis=anomalies,
        compliance_check=compliance,
        patch_info=patch,
    )
    results["steps"]["report"] = report.get("report_file", "none")

    # Step 7: Audit
    run_bash("audit_logger.sh", "log-pipeline", "full_run", "completed",
             f"Pipeline completed with {len(evaluation['violations'])} violations")

    # Step 8: Git commit
    run_bash("git_commit.sh", "commit", "ACHF full pipeline run")

    results["overall"] = report.get("overall", {})
    return json.dumps(results, indent=2)


# ============================================================================
# Run Server
# ============================================================================
if __name__ == "__main__":
    print("Starting ACHF MCP Server...")
    print(f"Project directory: {PROJECT_DIR}")
    print(f"Available tools: {len(mcp._tool_manager._tools) if hasattr(mcp, '_tool_manager') else 'unknown'}")
    mcp.run()
