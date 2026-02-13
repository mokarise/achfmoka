"""
ACHF - Report Generator
Generates comprehensive security reports from scan results, analysis, and patches.
"""

import json
import os
import glob
from datetime import datetime, timezone

PROJECT_DIR = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))


class ReportGenerator:
    """Generates comprehensive ACHF reports."""

    def __init__(self):
        self.data_dir = os.path.join(PROJECT_DIR, "data")
        self.reports_dir = os.path.join(self.data_dir, "reports")
        os.makedirs(self.reports_dir, exist_ok=True)

    def generate_full_report(
        self,
        scan_results: dict = None,
        rule_evaluation: dict = None,
        anomaly_analysis: dict = None,
        compliance_check: dict = None,
        patch_info: dict = None,
        validation_result: dict = None,
    ) -> dict:
        """Generate a full pipeline report."""
        timestamp = datetime.now(timezone.utc).isoformat()

        report = {
            "report_type": "achf_full_pipeline",
            "generated_at": timestamp,
            "hostname": os.uname().nodename if hasattr(os, "uname") else "unknown",
            "framework_version": "1.0.0",
            "sections": {},
        }

        # Scan results section
        if scan_results:
            report["sections"]["scan"] = {
                "summary": scan_results.get("summary", {}),
                "findings_count": len(scan_results.get("findings", [])),
                "risk_score": scan_results.get("risk_score", 0),
            }

        # Rule evaluation section
        if rule_evaluation:
            report["sections"]["rule_evaluation"] = {
                "total_rules": rule_evaluation.get("total_rules", 0),
                "violations_count": len(rule_evaluation.get("violations", [])),
                "compliance_percentage": rule_evaluation.get("compliance_percentage", 0),
                "risk_score": rule_evaluation.get("risk_score", 0),
                "top_violations": rule_evaluation.get("violations", [])[:5],
            }

        # Anomaly analysis section
        if anomaly_analysis:
            report["sections"]["anomaly_analysis"] = {
                "source": anomaly_analysis.get("source", "unknown"),
                "anomalies_found": len(anomaly_analysis.get("anomalies", [])),
                "risk_rating": anomaly_analysis.get("risk_rating", "unknown"),
                "anomalies": anomaly_analysis.get("anomalies", []),
            }

        # Compliance section
        if compliance_check:
            report["sections"]["compliance"] = {
                "score": compliance_check.get("compliance_score", 0),
                "standards": compliance_check.get("standards", []),
                "compliant": compliance_check.get("compliant", 0),
                "non_compliant": compliance_check.get("non_compliant", 0),
            }

        # Patch section
        if patch_info:
            report["sections"]["patch"] = {
                "patch_id": patch_info.get("patch_id", "none"),
                "status": patch_info.get("status", "none"),
                "generation_method": patch_info.get("generation_method", "unknown"),
                "safety_check": patch_info.get("safety_check", {}).get("risk_level", "unknown"),
            }

        # Validation section
        if validation_result:
            report["sections"]["validation"] = {
                "overall_result": validation_result.get("overall_result", "unknown"),
                "tests_passed": validation_result.get("summary", {}).get("passed", 0),
                "tests_failed": validation_result.get("summary", {}).get("failed", 0),
            }

        # Overall summary
        report["overall"] = self._compute_overall(report["sections"])

        # Save report
        report_file = os.path.join(
            self.reports_dir,
            f"report_{datetime.now(timezone.utc).strftime('%Y%m%d_%H%M%S')}.json",
        )
        with open(report_file, "w") as f:
            json.dump(report, f, indent=2)

        report["report_file"] = report_file
        return report

    def _compute_overall(self, sections: dict) -> dict:
        """Compute overall assessment from all sections."""
        risk_indicators = []

        scan = sections.get("scan", {})
        if scan.get("risk_score", 0) > 50:
            risk_indicators.append("high_scan_risk")

        evaluation = sections.get("rule_evaluation", {})
        if evaluation.get("violations_count", 0) > 5:
            risk_indicators.append("many_violations")

        compliance = sections.get("compliance", {})
        if compliance.get("score", 100) < 50:
            risk_indicators.append("low_compliance")

        if not risk_indicators:
            status = "healthy"
        elif len(risk_indicators) >= 2:
            status = "critical"
        else:
            status = "needs_attention"

        return {
            "status": status,
            "risk_indicators": risk_indicators,
            "recommendation": self._get_recommendation(status),
        }

    def _get_recommendation(self, status: str) -> str:
        if status == "critical":
            return "Immediate remediation required. Multiple security issues detected."
        elif status == "needs_attention":
            return "Security improvements recommended. Apply generated patches after review."
        else:
            return "System is in good security posture. Continue monitoring."

    def list_reports(self) -> list:
        """List all generated reports."""
        reports = glob.glob(os.path.join(self.reports_dir, "report_*.json"))
        return sorted(reports, reverse=True)

    def get_latest_report(self) -> dict:
        """Get the most recent report."""
        reports = self.list_reports()
        if reports:
            with open(reports[0], "r") as f:
                return json.load(f)
        return {"error": "No reports found"}


if __name__ == "__main__":
    gen = ReportGenerator()
    # Demo report
    report = gen.generate_full_report(
        scan_results={"summary": {"critical_and_high": 3, "warnings": 5}, "risk_score": 45, "findings": [{}]*8},
        rule_evaluation={"total_rules": 18, "violations": [{"rule_id": "SSH-001"}]*7, "compliance_percentage": 61.1, "risk_score": 38.9},
        compliance_check={"compliance_score": 40.0, "standards": ["CIS"], "compliant": 4, "non_compliant": 6},
    )
    print(json.dumps(report, indent=2))
