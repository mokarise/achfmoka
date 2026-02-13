"""
ACHF - Anomaly Detector
Uses the Anthropic Claude API for intelligent analysis of SSH configurations.
Detects anomalies beyond rule-based checks using LLM reasoning.
"""

import json
import os
import sys
from typing import Optional

# Add project root to path
PROJECT_DIR = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, PROJECT_DIR)

try:
    import anthropic
    HAS_ANTHROPIC = True
except ImportError:
    HAS_ANTHROPIC = False


ANALYSIS_PROMPT = """You are a senior cybersecurity engineer specializing in SSH hardening and configuration security.

Analyze the following SSH configuration and scan results for:
1. Security anomalies that rule-based checks might miss
2. Contextual vulnerabilities (e.g., combinations of settings that create risks)
3. Configuration drift from security best practices
4. Potential indicators of compromise or tampering
5. Recommendations prioritized by risk

SSH Configuration:
```
{config}
```

Scan Results:
```json
{scan_results}
```

Respond in JSON format:
{{
    "anomalies": [
        {{
            "id": "ANOM-001",
            "severity": "high|medium|low",
            "description": "...",
            "affected_parameters": ["..."],
            "recommendation": "...",
            "confidence": 0.0-1.0
        }}
    ],
    "contextual_risks": [
        {{
            "description": "...",
            "risk_level": "high|medium|low",
            "parameters_involved": ["..."]
        }}
    ],
    "overall_assessment": "...",
    "risk_rating": "critical|high|medium|low"
}}"""


class AnomalyDetector:
    """LLM-powered anomaly detection for SSH configurations."""

    def __init__(self, api_key: Optional[str] = None):
        self.api_key = api_key or os.environ.get("ANTHROPIC_API_KEY", "")
        self.client = None
        if HAS_ANTHROPIC and self.api_key:
            self.client = anthropic.Anthropic(api_key=self.api_key)

    def analyze(self, config_content: str, scan_results: Optional[dict] = None) -> dict:
        """Analyze SSH config using LLM for anomaly detection."""
        if not self.client:
            return self._fallback_analysis(config_content, scan_results)

        scan_json = json.dumps(scan_results, indent=2) if scan_results else "{}"
        prompt = ANALYSIS_PROMPT.format(config=config_content, scan_results=scan_json)

        try:
            response = self.client.messages.create(
                model="claude-sonnet-4-20250514",
                max_tokens=2000,
                messages=[{"role": "user", "content": prompt}],
            )

            text = response.content[0].text

            # Extract JSON from response
            json_start = text.find("{")
            json_end = text.rfind("}") + 1
            if json_start >= 0 and json_end > json_start:
                result = json.loads(text[json_start:json_end])
                result["source"] = "llm_analysis"
                result["model"] = "claude-sonnet-4-20250514"
                return result

        except Exception as e:
            return {
                "error": str(e),
                "source": "llm_analysis_failed",
                "fallback": self._fallback_analysis(config_content, scan_results),
            }

        return self._fallback_analysis(config_content, scan_results)

    def _fallback_analysis(self, config_content: str, scan_results: Optional[dict] = None) -> dict:
        """Rule-based fallback when LLM is not available."""
        anomalies = []
        config_lines = {}
        for line in config_content.splitlines():
            line = line.strip()
            if line and not line.startswith("#"):
                parts = line.split(None, 1)
                if len(parts) == 2:
                    config_lines[parts[0].lower()] = parts[1]

        # Contextual checks
        root_login = config_lines.get("permitrootlogin", "")
        pass_auth = config_lines.get("passwordauthentication", "")

        if root_login == "yes" and pass_auth == "yes":
            anomalies.append({
                "id": "ANOM-F01",
                "severity": "high",
                "description": "Root login + password auth = brute force target",
                "affected_parameters": ["PermitRootLogin", "PasswordAuthentication"],
                "recommendation": "Disable both root login and password authentication",
                "confidence": 0.95,
            })

        if config_lines.get("x11forwarding", "") == "yes" and config_lines.get("allowtcpforwarding", "") == "yes":
            anomalies.append({
                "id": "ANOM-F02",
                "severity": "medium",
                "description": "X11 + TCP forwarding both enabled increases attack surface",
                "affected_parameters": ["X11Forwarding", "AllowTcpForwarding"],
                "recommendation": "Disable both forwarding types",
                "confidence": 0.85,
            })

        alive_interval = config_lines.get("clientaliveinterval", "0")
        if alive_interval == "0" and config_lines.get("clientalivecountmax", "") == "":
            anomalies.append({
                "id": "ANOM-F03",
                "severity": "medium",
                "description": "No idle session timeout configured - sessions persist indefinitely",
                "affected_parameters": ["ClientAliveInterval", "ClientAliveCountMax"],
                "recommendation": "Set ClientAliveInterval to 300 and ClientAliveCountMax to 3",
                "confidence": 0.90,
            })

        loglevel = config_lines.get("loglevel", "INFO")
        if loglevel.upper() in ("QUIET", "FATAL", "ERROR"):
            anomalies.append({
                "id": "ANOM-F04",
                "severity": "high",
                "description": "Insufficient logging may indicate tampering to hide activity",
                "affected_parameters": ["LogLevel"],
                "recommendation": "Set LogLevel to VERBOSE for audit compliance",
                "confidence": 0.80,
            })

        risk_rating = "low"
        if any(a["severity"] == "high" for a in anomalies):
            risk_rating = "high"
        elif any(a["severity"] == "medium" for a in anomalies):
            risk_rating = "medium"

        return {
            "anomalies": anomalies,
            "contextual_risks": [],
            "overall_assessment": f"Fallback analysis found {len(anomalies)} anomalies",
            "risk_rating": risk_rating,
            "source": "fallback_rules",
        }


def analyze_config(config_path: Optional[str] = None, scan_report_path: Optional[str] = None) -> dict:
    """Analyze a configuration file."""
    detector = AnomalyDetector()

    config_content = ""
    if config_path and os.path.exists(config_path):
        with open(config_path, "r") as f:
            config_content = f.read()
    else:
        config_content = """PermitRootLogin yes
PasswordAuthentication yes
X11Forwarding yes
MaxAuthTries 6
LogLevel INFO
ClientAliveInterval 0"""

    scan_results = None
    if scan_report_path and os.path.exists(scan_report_path):
        with open(scan_report_path, "r") as f:
            scan_results = json.load(f)

    return detector.analyze(config_content, scan_results)


if __name__ == "__main__":
    result = analyze_config(
        sys.argv[1] if len(sys.argv) > 1 else None,
        sys.argv[2] if len(sys.argv) > 2 else None,
    )
    print(json.dumps(result, indent=2))
