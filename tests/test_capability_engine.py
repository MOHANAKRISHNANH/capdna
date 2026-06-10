"""Tests for the Capability Engine."""

import os
import tempfile
import pytest
from capdna.engines.capability_engine import analyze_repository, detect_languages


def test_detect_python(tmp_path):
    """Should detect Python when .py files exist."""
    (tmp_path / "main.py").write_text("import requests\n")
    langs = detect_languages(str(tmp_path))
    assert "python" in langs


def test_analyze_network_capability(tmp_path):
    """Should detect network capability from requests import."""
    (tmp_path / "app.py").write_text("import requests\nrequests.get('http://example.com')\n")
    result = analyze_repository(str(tmp_path))
    assert "network" in result["capabilities"]


def test_analyze_no_capabilities(tmp_path):
    """A simple file with no suspicious imports should have no capabilities."""
    (tmp_path / "utils.py").write_text("def add(a, b):\n    return a + b\n")
    result = analyze_repository(str(tmp_path))
    assert result["capabilities"] == []


def test_files_analyzed_count(tmp_path):
    """Should count files correctly."""
    (tmp_path / "a.py").write_text("x = 1\n")
    (tmp_path / "b.py").write_text("y = 2\n")
    result = analyze_repository(str(tmp_path))
    assert result["files_analyzed"] == 2