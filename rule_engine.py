"""
ACHF - Rule Engine
Evaluates SSH configurations against hardening rules.
Identifies violations and calculates risk scores.
"""

import json
import os
from typing import Optional
from dataclasses import dataclass, asdict

PROJECT_DIR = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
RULES_FILE = os.path.join(PROJECT_DIR, "config", "hardening_rules.json")
POLICY_FILE = os.path.join(PROJECT_DIR, "config", "baseline_policy.json")


@dataclass
class Violation:
    rule_id: str
    parameter: str
    current_value: str
    expected_value: str
    severity: str
    category: str
    description: str

    def to_dict(self):
        return asdict(self)


class RuleEngine:
    """Evaluates SSH configurations against defined hardening rules."""

    SEVERITY_WEIGHTS = {
        "critical": 10,
        "high": 7,
        "medium": 4,
        "low": 1,
        "info": 0,
    }

    def __init__(self, rules_file: str = RULES_FILE, policy_file: str = POLICY_FILE):
        self.rules = self._load_rules(rules_file)
        self.policy = self._load_policy(policy_file)

    def _load_rules(self, path: str) -> list:
        try:
            with open(path, "r") as f:
                data = json.load(f)
                return data.get("rules", [])
        except (FileNotFoundError, json.JSONDecodeError):
            return []

    def _load_policy(self, path: str) -> dict:
        try:
            with open(path, "r") as f:
                return json.load(f)
        except (FileNotFoundError, json.JSONDecodeError):
            return {}

    def parse_ssh_config(self, config_content: str) -> dict:
        """Parse SSH config content into a dictionary."""
        params = {}
        for line in config_content.splitlines():
            line = line.strip()
            if not line or line.startswith("#"):
                continue
            parts = line.split(None, 1)
            if len(parts) == 2:
                params[parts[0].lower()] = parts[1]
        return params

    def evaluate(self, config_content: str) -> dict:
        """Evaluate SSH config against all rules. Returns findings."""
        params = self.parse_ssh_config(config_content)
        violations = []
        passed = []

        for rule in self.rules:
            param_name = rule["parameter"].lower()
            expected = rule["expected"]
            current = params.get(param_name, "not set")

            if self._check_violation(param_name, current, expected, rule):
                violations.append(Violation(
                    rule_id=rule["id"],
                    parameter=rule["parameter"],
                    current_value=current,
                    expected_value=expected,
                    severity=rule["severity"],
                    category=rule["category"],
                    description=rule["description"],
                ))
            else:
                passed.append({
                    "rule_id": rule["id"],
                    "parameter": rule["parameter"],
                    "status": "compliant",
                })

        risk_score = self._calculate_risk_score(violations)

        return {
            "total_rules": len(self.rules),
            "violations": [v.to_dict() for v in violations],
            "passed": passed,
            "risk_score": risk_score,
            "compliance_percentage": round(
                len(passed) / max(len(self.rules), 1) * 100, 1
            ),
        }

    def _check_violation(self, param: str, current: str, expected: str, rule: dict) -> bool:
        """Check if a parameter violates the expected rule."""
        if current == "not set":
            # Some parameters have secure defaults
            secure_defaults = {
                "permitemptypasswords": "no",
                "protocol": "2",
                "strictmodes": "yes",
            }
            if param in secure_defaults and secure_defaults[param] == expected:
                return False
            return True

        # Normalize for comparison
        current_lower = current.lower().strip()
        expected_lower = expected.lower().strip()

        # Direct comparison
        if current_lower == expected_lower:
            return False

        # Numeric comparison for threshold values
        if param in ("maxauthtries", "clientaliveinterval", "logingracetime", "clientalivecountmax"):
            try:
                current_val = int(current_lower.rstrip("sm"))
                expected_val = int(expected_lower.rstrip("sm"))
                if param in ("maxauthtries", "logingracetime", "clientalivecountmax"):
                    return current_val > expected_val
                else:  # clientaliveinterval - should be > 0
                    return current_val == 0
            except ValueError:
                return True

        return True

    def _calculate_risk_score(self, violations: list) -> float:
        """Calculate overall risk score (0-100)."""
        if not violations:
            return 0.0

        total_weight = sum(
            self.SEVERITY_WEIGHTS.get(v.severity, 0) for v in violations
        )
        max_possible = len(self.rules) * 10  # max severity weight
        return round(min(total_weight / max(max_possible, 1) * 100, 100), 1)

    def get_remediation_priority(self, violations: list) -> list:
        """Sort violations by priority for remediation."""
        severity_order = {"critical": 0, "high": 1, "medium": 2, "low": 3, "info": 4}
        return sorted(violations, key=lambda v: severity_order.get(v.get("severity", "info"), 5))

    def evaluate_scan_report(self, scan_report_path: str) -> dict:
        """Evaluate a scan report JSON file from the bash scanner."""
        try:
            with open(scan_report_path, "r") as f:
                report = json.load(f)

            findings = report.get("findings", [])
            violations = []
            for finding in findings:
                if finding.get("severity") in ("critical", "high", "medium"):
                    violations.append(finding)

            return {
                "source": scan_report_path,
                "total_findings": len(findings),
                "actionable_findings": len(violations),
                "findings": violations,
                "risk_score": report.get("risk_score", 0),
            }
        except (FileNotFoundError, json.JSONDecodeError) as e:
            return {"error": str(e)}


def run_evaluation(config_path: Optional[str] = None) -> dict:
    """Run a full evaluation. Can accept a config file path or use default."""
    engine = RuleEngine()

    if config_path and os.path.exists(config_path):
        with open(config_path, "r") as f:
            config_content = f.read()
    else:
        # Default SSH config for evaluation
        config_content = """
Port 22
PermitRootLogin yes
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
"""

    return engine.evaluate(config_content)


if __name__ == "__main__":
    import sys

    config_path = sys.argv[1] if len(sys.argv) > 1 else None
    result = run_evaluation(config_path)
    print(json.dumps(result, indent=2))
