"""Tests for the Drift Engine."""

from capdna.engines.drift_engine import compare_profiles


OLD = {
    "fingerprint": "aaa",
    "capabilities": ["network", "filesystem"],
    "version": "1.0.0",
    "files_analyzed": 5,
    "languages": ["python"],
    "summary": {"risk_level": "medium"},
}

NEW_WITH_SUBPROCESS = {
    "fingerprint": "bbb",
    "capabilities": ["network", "filesystem", "subprocess"],
    "version": "1.0.1",
    "files_analyzed": 6,
    "languages": ["python"],
    "summary": {"risk_level": "high"},
}

SAME = {**OLD, "fingerprint": "aaa"}


def test_drift_detected_on_new_capability():
    report = compare_profiles(OLD, NEW_WITH_SUBPROCESS)
    assert report["verdict"] == "DRIFT_DETECTED"
    assert "subprocess" in report["added_capabilities"]


def test_no_drift_on_identical():
    report = compare_profiles(OLD, SAME)
    assert report["verdict"] == "NO_DRIFT"
    assert report["added_capabilities"] == []


def test_high_risk_score_for_subprocess():
    report = compare_profiles(OLD, NEW_WITH_SUBPROCESS)
    assert report["risk_score"] >= 8
    assert report["risk_level"] == "high"