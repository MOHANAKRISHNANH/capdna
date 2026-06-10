"""
DNA Generator

Responsible for:
  - Normalizing the capability graph from the Capability Engine
  - Creating a stable fingerprint (SHA-256 hash of sorted capabilities)
  - Adding versioning and metadata
  - Writing the dna.json output file
"""

import hashlib
import json
from datetime import datetime, timezone
from pathlib import Path
from typing import Any


def generate_fingerprint(capabilities: list[str]) -> str:
    """
    Create a stable SHA-256 fingerprint from the sorted capability list.
    Sorting ensures the fingerprint is identical for the same capability set
    regardless of the order they were discovered.
    """
    sorted_caps = sorted(capabilities)
    caps_string = ",".join(sorted_caps)
    return hashlib.sha256(caps_string.encode()).hexdigest()[:16]


def generate_dna(
    analysis_result: dict[str, Any],
    output_path: str = "dna.json",
    version: str = "1.0.0",
) -> dict[str, Any]:
    """
    Transform raw analysis results into a structured dna.json file.

    The dna.json format:
    {
        "version": "1.0.0",
        "fingerprint": "abc123...",
        "generated_at": "2024-01-01T00:00:00Z",
        "root": "/absolute/path/to/repo",
        "languages": ["python"],
        "files_analyzed": 12,
        "capabilities": ["network", "filesystem"],
        "capability_graph": { ... },
        "summary": {
            "total_capabilities": 2,
            "risk_level": "medium"
        }
    }
    """
    capabilities = analysis_result.get("capabilities", [])
    fingerprint = generate_fingerprint(capabilities)
    risk_level = _calculate_risk_level(capabilities)

    dna = {
        "version": version,
        "fingerprint": fingerprint,
        "generated_at": datetime.now(timezone.utc).isoformat(),
        "root": analysis_result.get("root", "."),
        "languages": analysis_result.get("languages", []),
        "files_analyzed": analysis_result.get("files_analyzed", 0),
        "capabilities": capabilities,
        "capability_graph": analysis_result.get("capability_graph", {}),
        "summary": {
            "total_capabilities": len(capabilities),
            "risk_level": risk_level,
        },
    }

    # Write to disk
    output = Path(output_path)
    output.write_text(json.dumps(dna, indent=2), encoding="utf-8")

    return dna


def load_dna(path: str) -> dict[str, Any]:
    """Load and parse an existing dna.json file."""
    return json.loads(Path(path).read_text(encoding="utf-8"))


def _calculate_risk_level(capabilities: list[str]) -> str:
    """
    Assign a risk level based on the combination of active capabilities.

    Rules:
      - subprocess OR (network AND filesystem) → high
      - network OR database OR crypto         → medium
      - everything else                       → low
    """
    caps = set(capabilities)

    if "subprocess" in caps:
        return "high"
    if "network" in caps and "filesystem" in caps:
        return "high"
    if caps & {"network", "database", "crypto"}:
        return "medium"
    return "low"