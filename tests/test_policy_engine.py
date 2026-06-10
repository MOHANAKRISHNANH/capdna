"""Tests for the Policy Engine."""

from capdna.engines.policy_engine import enforce, validate_policy_file


DNA_WITH_SUBPROCESS = {
    "capabilities": ["network", "subprocess"],
    "summary": {"risk_level": "high"},
}

DNA_NETWORK_ONLY = {
    "capabilities": ["network"],
    "summary": {"risk_level": "medium"},
}

BLOCK_POLICY = {
    "mode": "block",
    "denied_capabilities": ["subprocess"],
    "required_capabilities": [],
    "max_risk_level": "high",
}

WARN_POLICY = {
    "mode": "warn",
    "denied_capabilities": ["subprocess"],
    "required_capabilities": [],
    "max_risk_level": "high",
}


def test_block_mode_fails_on_denied_capability():
    result = enforce(DNA_WITH_SUBPROCESS, BLOCK_POLICY)
    assert result["passed"] is False
    assert result["verdict"] == "FAIL"


def test_warn_mode_passes_with_warning():
    result = enforce(DNA_WITH_SUBPROCESS, WARN_POLICY)
    assert result["passed"] is True
    assert result["verdict"] == "WARN"
    assert len(result["warnings"]) > 0


def test_passes_when_no_violations():
    result = enforce(DNA_NETWORK_ONLY, BLOCK_POLICY)
    assert result["passed"] is True
    assert result["verdict"] == "PASS"


def test_validate_policy_catches_invalid_mode():
    errors = validate_policy_file({"mode": "explode"})
    assert any("mode" in e.lower() for e in errors)