"""
Go Analyzer — scans Go source files using regex-based import detection.

Go files declare all imports at the top, making regex reliable here.
"""

import os
import re
from pathlib import Path
from typing import Any

# Maps Go import paths → capability category
GO_CAPABILITY_MAP = {
    "net/http":     "network",
    "net":          "network",
    "net/url":      "network",
    "crypto":       "crypto",
    "crypto/tls":   "crypto",
    "crypto/sha256":"crypto",
    "os/exec":      "subprocess",
    "os":           "filesystem",
    "io/ioutil":    "filesystem",
    "bufio":        "filesystem",
    "database/sql": "database",
    "os":           "env_access",   # os.Getenv
}

# Pattern to find all Go import paths
IMPORT_PATTERN = re.compile(r'"([^"]+)"')


def analyze_go_file(filepath: str) -> dict[str, Any]:
    """
    Scan a single .go file for import-based capability indicators.
    """
    capabilities = set()
    details = []

    try:
        source = Path(filepath).read_text(encoding="utf-8", errors="ignore")
    except OSError:
        return {"file": filepath, "capabilities": [], "details": []}

    for lineno, line in enumerate(source.splitlines(), start=1):
        for match in IMPORT_PATTERN.finditer(line):
            import_path = match.group(1)
            for key, cap in GO_CAPABILITY_MAP.items():
                if import_path == key or import_path.startswith(key + "/"):
                    if cap not in capabilities:
                        capabilities.add(cap)
                        details.append({
                            "capability": cap,
                            "evidence": f'import "{import_path}"',
                            "line": lineno,
                        })
                    break

    return {
        "file": filepath,
        "capabilities": sorted(capabilities),
        "details": details,
    }


def analyze_go_repo(root_path: str) -> list[dict[str, Any]]:
    """Walk a directory tree and analyze every .go file."""
    results = []
    for dirpath, dirnames, filenames in os.walk(root_path):
        dirnames[:] = [d for d in dirnames if not d.startswith(".")]
        for filename in filenames:
            if filename.endswith(".go"):
                full_path = os.path.join(dirpath, filename)
                results.append(analyze_go_file(full_path))
    return results