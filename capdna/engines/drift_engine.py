"""
Drift Engine

Responsible for:
  - Comparing two dna.json profiles (old vs new)
  - Computing the capability delta (added/removed)
  - Scoring the risk of the change
  - Generating a human-readable diff report
"""

from typing import Any


# Risk scores per capability (used to calculate drift severity)
CAPABILITY_RISK_SCORES: dict[str, int] = {
    "network":    8,
    "subprocess": 10,
    "filesystem": 5,
    "crypto":     7,
    "database":   6,
    "env_access": 4,
}


def compare_profiles(
    old_dna: dict[str, Any],
    new_dna: dict[str, Any],
) -> dict[str, Any]:
    """
    Compare two DNA profiles and return a full diff report.

    Return structure:
    {
        "fingerprint_changed": True,
        "old_fingerprint": "abc123",
        "new_fingerprint": "def456",
        "added_capabilities":   ["subprocess"],
        "removed_capabilities": ["env_access"],
        "unchanged_capabilities": ["network", "filesystem"],
        "risk_score": 10,
        "risk_level": "high",
        "verdict": "DRIFT_DETECTED",
        "summary": "1 capability added, 1 removed. Risk: HIGH",
        "details": { ... }
    }
    """
    old_caps = set(old_dna.get("capabilities", []))
    new_caps = set(new_dna.get("capabilities", []))

    added = sorted(new_caps - old_caps)
    removed = sorted(old_caps - new_caps)
    unchanged = sorted(old_caps & new_caps)

    risk_score = _calculate_drift_risk(added)
    risk_level = _score_to_level(risk_score)

    if added or removed:
        verdict = "DRIFT_DETECTED"
    else:
        verdict = "NO_DRIFT"

    summary_parts = []
    if added:
        summary_parts.append(f"{len(added)} capability added")
    if removed:
        summary_parts.append(f"{len(removed)} capability removed")
    if not summary_parts:
        summary_parts.append("No capability changes detected")

    summary = ", ".join(summary_parts)
    if added or removed:
        summary += f". Risk: {risk_level.upper()}"

    return {
        "fingerprint_changed": old_dna.get("fingerprint") != new_dna.get("fingerprint"),
        "old_fingerprint": old_dna.get("fingerprint", "unknown"),
        "new_fingerprint": new_dna.get("fingerprint", "unknown"),
        "old_version": old_dna.get("version", "unknown"),
        "new_version": new_dna.get("version", "unknown"),
        "added_capabilities": added,
        "removed_capabilities": removed,
        "unchanged_capabilities": unchanged,
        "risk_score": risk_score,
        "risk_level": risk_level,
        "verdict": verdict,
        "summary": summary,
        "details": {
            "old_files_analyzed": old_dna.get("files_analyzed", 0),
            "new_files_analyzed": new_dna.get("files_analyzed", 0),
            "old_languages": old_dna.get("languages", []),
            "new_languages": new_dna.get("languages", []),
        },
    }


def _calculate_drift_risk(added_capabilities: list[str]) -> int:
    """Sum up risk scores for newly added capabilities."""
    return sum(CAPABILITY_RISK_SCORES.get(cap, 3) for cap in added_capabilities)


def _score_to_level(score: int) -> str:
    """Convert a numeric risk score to a human label."""
    if score >= 8:
        return "high"
    if score >= 4:
        return "medium"
    if score > 0:
        return "low"
    return "none"