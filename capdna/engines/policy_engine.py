"""
Policy Engine

Responsible for:
  - Loading and validating policy definitions
  - Checking a DNA profile against the policy
  - Returning Pass/Fail with actionable messages
  - Supporting three enforcement modes: audit / warn / block

Policy file format (capdna-policy.json):
{
    "version": "1.0",
    "mode": "block",          # audit | warn | block
    "denied_capabilities": ["subprocess", "network"],
    "required_capabilities": [],
    "max_risk_level": "medium"
}
"""

import json
from pathlib import Path
from typing import Any

RISK_ORDER = {"none": 0, "low": 1, "medium": 2, "high": 3}

DEFAULT_POLICY = {
    "version": "1.0",
    "mode": "warn",
    "denied_capabilities": [],
    "required_capabilities": [],
    "max_risk_level": "high",
}


def load_policy(path: str) -> dict[str, Any]:
    """Load a policy JSON file, falling back to defaults if not found."""
    p = Path(path)
    if not p.exists():
        return DEFAULT_POLICY.copy()
    return json.loads(p.read_text(encoding="utf-8"))


def validate_policy_file(policy: dict[str, Any]) -> list[str]:
    """
    Check that a policy file is well-formed.
    Returns a list of validation error messages (empty = valid).
    """
    errors = []
    valid_modes = {"audit", "warn", "block"}
    valid_levels = set(RISK_ORDER.keys())

    if "mode" not in policy:
        errors.append("Policy missing required field: 'mode'")
    elif policy["mode"] not in valid_modes:
        errors.append(f"Invalid mode '{policy['mode']}'. Must be one of: {valid_modes}")

    if "max_risk_level" in policy and policy["max_risk_level"] not in valid_levels:
        errors.append(
            f"Invalid max_risk_level '{policy['max_risk_level']}'. "
            f"Must be one of: {valid_levels}"
        )

    return errors


def enforce(
    dna: dict[str, Any],
    policy: dict[str, Any],
) -> dict[str, Any]:
    """
    Check a DNA profile against the policy.

    Returns:
    {
        "passed": True/False,
        "mode": "block",
        "violations": [
            {"type": "denied_capability", "capability": "subprocess",
             "message": "Capability 'subprocess' is denied by policy"}
        ],
        "warnings": [...],
        "verdict": "PASS" / "FAIL" / "WARN"
    }
    """
    violations = []
    warnings = []

    active_caps = set(dna.get("capabilities", []))
    risk_level = dna.get("summary", {}).get("risk_level", "none")
    mode = policy.get("mode", "warn")

    # Check denied capabilities
    for denied_cap in policy.get("denied_capabilities", []):
        if denied_cap in active_caps:
            msg = f"Capability '{denied_cap}' is denied by policy"
            violations.append({
                "type": "denied_capability",
                "capability": denied_cap,
                "message": msg,
            })

    # Check required capabilities
    for required_cap in policy.get("required_capabilities", []):
        if required_cap not in active_caps:
            msg = f"Required capability '{required_cap}' is missing"
            violations.append({
                "type": "missing_required_capability",
                "capability": required_cap,
                "message": msg,
            })

    # Check risk level ceiling
    max_risk = policy.get("max_risk_level", "high")
    if RISK_ORDER.get(risk_level, 0) > RISK_ORDER.get(max_risk, 3):
        msg = (
            f"Risk level '{risk_level}' exceeds policy maximum '{max_risk}'"
        )
        violations.append({
            "type": "risk_level_exceeded",
            "capability": None,
            "message": msg,
        })

    # Determine outcome based on mode
    has_violations = len(violations) > 0

    if mode == "audit":
        # Audit mode: always pass, but log everything
        passed = True
        verdict = "AUDIT"
        if has_violations:
            warnings = violations.copy()
            violations = []
    elif mode == "warn":
        # Warn mode: pass but print warnings
        passed = True
        verdict = "WARN" if has_violations else "PASS"
        warnings = violations.copy()
        violations = []
    else:
        # Block mode: fail on any violation
        passed = not has_violations
        verdict = "FAIL" if has_violations else "PASS"

    return {
        "passed": passed,
        "mode": mode,
        "violations": violations,
        "warnings": warnings,
        "verdict": verdict,
        "checked_capabilities": sorted(active_caps),
        "risk_level": risk_level,
    }