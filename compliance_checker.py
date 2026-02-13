"""
ACHF - Compliance Checker
Validates SSH configurations and patches against baseline security policies.
"""

import json
import os
from typing import Optional

PROJECT_DIR = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
POLICY_FILE = os.path.join(PROJECT_DIR, "config", "baseline_policy.json")


class ComplianceChecker:
    """Checks configurations against security baseline policies."""

    def __init__(self, policy_file: str = POLICY_FILE):
        self.policy = self._load_policy(policy_file)

    def _load_policy(self, path: str) -> dict:
        try:
            with open(path, "r") as f:
                return json.load(f)
        except (FileNotFoundError, json.JSONDecodeError):
            return {}

    def check_compliance(self, config_content: str) -> dict:
        """Check SSH config against baseline policy."""
        params = {}
        for line in config_content.splitlines():
            line = line.strip()
            if line and not line.startswith("#"):
                parts = line.split(None, 1)
                if len(parts) == 2:
                    params[parts[0].lower()] = parts[1]

        results = []
        policies = self.policy.get("policies", {})

        # Authentication checks
        auth = policies.get("authentication", {})
        if auth.get("disable_root_login"):
            val = params.get("permitrootlogin", "yes")
            results.append({
                "policy": "disable_root_login",
                "compliant": val.lower() == "no",
                "current": val,
                "expected": "no",
            })

        if auth.get("require_key_based_auth"):
            val = params.get("passwordauthentication", "yes")
            results.append({
                "policy": "require_key_based_auth",
                "compliant": val.lower() == "no",
                "current": val,
                "expected": "no (PasswordAuthentication)",
            })

        max_auth = auth.get("max_auth_attempts", 3)
        val = params.get("maxauthtries", "6")
        try:
            results.append({
                "policy": "max_auth_attempts",
                "compliant": int(val) <= max_auth,
                "current": val,
                "expected": f"<= {max_auth}",
            })
        except ValueError:
            pass

        # Cryptography checks
        crypto = policies.get("cryptography", {})
        forbidden_ciphers = crypto.get("forbidden_ciphers", [])
        current_ciphers = params.get("ciphers", "")
        cipher_violations = [c for c in forbidden_ciphers if c in current_ciphers]
        results.append({
            "policy": "forbidden_ciphers",
            "compliant": len(cipher_violations) == 0,
            "current": current_ciphers or "system default",
            "violations": cipher_violations,
        })

        forbidden_macs = crypto.get("forbidden_macs", [])
        current_macs = params.get("macs", "")
        mac_violations = [m for m in forbidden_macs if m in current_macs]
        results.append({
            "policy": "forbidden_macs",
            "compliant": len(mac_violations) == 0,
            "current": current_macs or "system default",
            "violations": mac_violations,
        })

        # Network checks
        network = policies.get("network", {})
        if network.get("disable_x11_forwarding"):
            val = params.get("x11forwarding", "yes")
            results.append({
                "policy": "disable_x11_forwarding",
                "compliant": val.lower() == "no",
                "current": val,
                "expected": "no",
            })

        if network.get("disable_tcp_forwarding"):
            val = params.get("allowtcpforwarding", "yes")
            results.append({
                "policy": "disable_tcp_forwarding",
                "compliant": val.lower() == "no",
                "current": val,
                "expected": "no",
            })

        # Audit checks
        audit = policies.get("audit", {})
        min_log = audit.get("min_log_level", "VERBOSE")
        log_levels = ["QUIET", "FATAL", "ERROR", "INFO", "VERBOSE", "DEBUG", "DEBUG1", "DEBUG2", "DEBUG3"]
        current_log = params.get("loglevel", "INFO")
        try:
            current_idx = log_levels.index(current_log.upper())
            expected_idx = log_levels.index(min_log.upper())
            results.append({
                "policy": "min_log_level",
                "compliant": current_idx >= expected_idx,
                "current": current_log,
                "expected": f">= {min_log}",
            })
        except ValueError:
            pass

        # Calculate summary
        compliant_count = sum(1 for r in results if r.get("compliant", False))
        total = len(results)

        return {
            "compliance_score": round(compliant_count / max(total, 1) * 100, 1),
            "total_checks": total,
            "compliant": compliant_count,
            "non_compliant": total - compliant_count,
            "standards": self.policy.get("compliance_standards", []),
            "results": results,
        }

    def validate_patch_output(self, pre_config: str, post_config: str) -> dict:
        """Compare compliance before and after patch application."""
        pre = self.check_compliance(pre_config)
        post = self.check_compliance(post_config)

        improvement = post["compliance_score"] - pre["compliance_score"]

        return {
            "pre_compliance": pre["compliance_score"],
            "post_compliance": post["compliance_score"],
            "improvement": round(improvement, 1),
            "pre_details": pre,
            "post_details": post,
            "regression": improvement < 0,
        }


def check(config_path: Optional[str] = None) -> dict:
    """Quick compliance check."""
    checker = ComplianceChecker()

    if config_path and os.path.exists(config_path):
        with open(config_path, "r") as f:
            content = f.read()
    else:
        content = """PermitRootLogin yes
PasswordAuthentication yes
X11Forwarding yes
MaxAuthTries 6
LogLevel INFO"""

    return checker.check_compliance(content)


if __name__ == "__main__":
    import sys
    result = check(sys.argv[1] if len(sys.argv) > 1 else None)
    print(json.dumps(result, indent=2))
