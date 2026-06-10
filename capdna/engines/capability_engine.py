"""
Capability Engine

Responsible for:
  - Detecting the project language(s)
  - Running the appropriate analyzer(s)
  - Aggregating per-file results into a normalized capability graph
  - Outputting a structured dict ready for the DNA Generator
"""

from typing import Any
from capdna.analyzers.python_analyzer import analyze_python_repo
from capdna.analyzers.go_analyzer import analyze_go_repo


# All capability categories this tool understands
ALL_CAPABILITIES = [
    "network",
    "filesystem",
    "subprocess",
    "crypto",
    "database",
    "env_access",
]


def detect_languages(root_path: str) -> list[str]:
    """
    Walk the repo root and detect which languages are present
    based on file extensions.
    """
    import os
    languages = set()
    for dirpath, dirnames, filenames in os.walk(root_path):
        dirnames[:] = [
            d for d in dirnames
            if d not in {"venv", ".venv", "node_modules", ".git", "__pycache__"}
        ]
        for filename in filenames:
            if filename.endswith(".py"):
                languages.add("python")
            elif filename.endswith(".go"):
                languages.add("go")
    return sorted(languages)


def analyze_repository(root_path: str) -> dict[str, Any]:
    """
    Run all applicable analyzers on the repository and return
    a normalized capability graph.

    Return structure:
    {
        "root": "/path/to/repo",
        "languages": ["python"],
        "files_analyzed": 12,
        "capabilities": ["network", "filesystem"],
        "capability_graph": {
            "network":    [{"file": "...", "evidence": "...", "line": 3}],
            "filesystem": [{"file": "...", "evidence": "...", "line": 7}],
        },
        "file_results": [ ... ]   # raw per-file output
    }
    """
    import os

    languages = detect_languages(root_path)
    all_file_results: list[dict] = []

    if "python" in languages:
        all_file_results.extend(analyze_python_repo(root_path))
    if "go" in languages:
        all_file_results.extend(analyze_go_repo(root_path))

    # Build the capability graph: category → list of evidence entries
    capability_graph: dict[str, list] = {cap: [] for cap in ALL_CAPABILITIES}

    for file_result in all_file_results:
        for detail in file_result.get("details", []):
            cap = detail["capability"]
            if cap in capability_graph:
                capability_graph[cap].append({
                    "file": file_result["file"],
                    "evidence": detail["evidence"],
                    "line": detail["line"],
                })

    # Only include categories that actually have evidence
    active_capabilities = [
        cap for cap in ALL_CAPABILITIES
        if len(capability_graph[cap]) > 0
    ]

    return {
        "root": os.path.abspath(root_path),
        "languages": languages,
        "files_analyzed": len(all_file_results),
        "capabilities": active_capabilities,
        "capability_graph": {
            cap: entries
            for cap, entries in capability_graph.items()
            if entries
        },
        "file_results": all_file_results,
    }