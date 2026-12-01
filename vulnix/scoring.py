"""Deterministic, documented security scoring engine for VULNIX."""

from __future__ import annotations

from typing import Any, Dict, List

SEVERITY_ORDER = ("Critical", "High", "Medium", "Low", "Informational")

SCORE_WEIGHTS: Dict[str, Dict[str, int]] = {
    "FAIL": {
        "Critical": 30,
        "High": 18,
        "Medium": 10,
        "Low": 4,
        "Informational": 0,
    },
    "WARNING": {
        "Critical": 15,
        "High": 10,
        "Medium": 5,
        "Low": 2,
        "Informational": 0,
    },
    "ERROR": {
        "Critical": 15,
        "High": 12,
        "Medium": 8,
        "Low": 4,
        "Informational": 4,
    },
    "PASS": {sev: 0 for sev in SEVERITY_ORDER},
    "INFORMATIONAL": {sev: 0 for sev in SEVERITY_ORDER},
}


def get_risk_level(score: int) -> str:
    """Map a 0-100 score to the standardized VULNIX risk label."""
    if score >= 90:
        return "Excellent"
    if score >= 75:
        return "Good"
    if score >= 50:
        return "Needs Improvement"
    if score >= 25:
        return "Poor"
    return "Critical"


def calculate_security_score(findings: List[Dict[str, Any]]) -> Dict[str, Any]:
    """
    Compute a reproducible 0-100 security score and summary counts from real findings.
    """
    score = 100
    deductions: List[Dict[str, Any]] = []

    passed_count = 0
    warning_count = 0
    failed_count = 0
    info_count = 0
    error_count = 0

    severity_counts = {
        "Critical": 0,
        "High": 0,
        "Medium": 0,
        "Low": 0,
        "Informational": 0,
    }

    for finding in findings:
        status = str(finding.get("status", "INFORMATIONAL")).upper()
        severity = str(finding.get("severity", "Informational"))
        if severity not in severity_counts:
            severity = "Informational"

        if status == "PASS":
            passed_count += 1
        elif status == "WARNING":
            warning_count += 1
            severity_counts[severity] += 1
        elif status == "FAIL":
            failed_count += 1
            severity_counts[severity] += 1
        elif status == "ERROR":
            error_count += 1
            severity_counts[severity] += 1
        else:
            info_count += 1

        weight = SCORE_WEIGHTS.get(status, {}).get(severity, 0)
        if weight > 0:
            score -= weight
            deductions.append(
                {
                    "name": finding.get("name", "Unnamed Check"),
                    "status": status,
                    "severity": severity,
                    "points": weight,
                }
            )

    final_score = max(0, min(100, score))
    risk_level = get_risk_level(final_score)
    total_deducted = sum(d["points"] for d in deductions)

    if deductions:
        deduction_summary = ", ".join(
            f"{d['name']} (-{d['points']} pts, {d['severity']} {d['status']})"
            for d in deductions[:6]
        )
        if len(deductions) > 6:
            deduction_summary += f", and {len(deductions) - 6} additional item(s)"
        explanation = (
            f"Started at 100/100. Deducted {total_deducted} total points across "
            f"{len(deductions)} non-passing check(s): {deduction_summary}. "
            f"Final score: {final_score}/100 ({risk_level})."
        )
    else:
        explanation = (
            f"Started at 100/100 with 0 point deductions across {passed_count} passed check(s). "
            f"Final score: {final_score}/100 ({risk_level})."
        )

    return {
        "score": final_score,
        "risk_level": risk_level,
        "explanation": explanation,
        "total_deducted": total_deducted,
        "deductions": deductions,
        "passed_count": passed_count,
        "warning_count": warning_count,
        "failed_count": failed_count,
        "info_count": info_count,
        "error_count": error_count,
        "total_findings": failed_count + warning_count + error_count,
        "severity_counts": severity_counts,
        "weights_reference": SCORE_WEIGHTS,
    }
