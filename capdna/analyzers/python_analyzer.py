"""
Python Analyzer — scans Python source files to extract capabilities.

Capabilities are grouped into categories:
  - network:     socket, requests, http, urllib usage
  - filesystem:  open(), os.path, shutil, pathlib usage
  - subprocess:  os.system(), subprocess calls
  - crypto:      hashlib, cryptography, ssl usage
  - database:    sqlite3, sqlalchemy, psycopg2 usage
  - env_access:  os.environ, dotenv usage
"""

import ast
import os
from pathlib import Path
from typing import Any

# Maps import names/calls → capability category
CAPABILITY_MAP = {
    # Network
    "socket":    "network",
    "requests":  "network",
    "httpx":     "network",
    "urllib":    "network",
    "aiohttp":   "network",
    "http":      "network",
    # Filesystem
    "open":      "filesystem",
    "pathlib":   "filesystem",
    "shutil":    "filesystem",
    "os.path":   "filesystem",
    # Subprocess
    "subprocess":  "subprocess",
    "os.system":   "subprocess",
    "os.popen":    "subprocess",
    # Crypto
    "hashlib":        "crypto",
    "cryptography":   "crypto",
    "ssl":            "crypto",
    "hmac":           "crypto",
    # Database
    "sqlite3":      "database",
    "sqlalchemy":   "database",
    "psycopg2":     "database",
    "pymongo":      "database",
    "redis":        "database",
    # Environment access
    "os.environ":  "env_access",
    "dotenv":      "env_access",
}


def analyze_python_file(filepath: str) -> dict[str, Any]:
    """
    Parse a single Python file using AST and extract capabilities.

    Returns a dict like:
    {
        "file": "capdna/cli.py",
        "capabilities": ["network", "filesystem"],
        "details": [
            {"capability": "network", "evidence": "import requests", "line": 3}
        ]
    }
    """
    capabilities = set()
    details = []

    try:
        source = Path(filepath).read_text(encoding="utf-8", errors="ignore")
        tree = ast.parse(source, filename=filepath)
    except (SyntaxError, OSError):
        # Skip unparseable or unreadable files
        return {"file": filepath, "capabilities": [], "details": []}

    for node in ast.walk(tree):
        # Check imports: `import requests` or `from requests import get`
        if isinstance(node, (ast.Import, ast.ImportFrom)):
            module = ""
            if isinstance(node, ast.Import):
                for alias in node.names:
                    module = alias.name.split(".")[0]
                    _check_and_record(module, node.lineno, f"import {alias.name}",
                                      capabilities, details)
            elif isinstance(node, ast.ImportFrom) and node.module:
                module = node.module.split(".")[0]
                _check_and_record(module, node.lineno,
                                  f"from {node.module} import ...",
                                  capabilities, details)

        # Check function calls: open(), os.system(), os.environ.get()
        elif isinstance(node, ast.Call):
            call_name = _get_call_name(node)
            if call_name:
                _check_and_record(call_name, getattr(node, "lineno", 0),
                                  f"{call_name}()", capabilities, details)

    return {
        "file": filepath,
        "capabilities": sorted(capabilities),
        "details": details,
    }


def _check_and_record(
    name: str,
    lineno: int,
    evidence: str,
    capabilities: set,
    details: list,
) -> None:
    """Check if 'name' matches a known capability and record it."""
    for key, cap in CAPABILITY_MAP.items():
        if name == key or name.startswith(key + "."):
            if cap not in capabilities:
                capabilities.add(cap)
                details.append({
                    "capability": cap,
                    "evidence": evidence,
                    "line": lineno,
                })
            break


def _get_call_name(node: ast.Call) -> str | None:
    """Extract a dotted function name from a Call AST node."""
    if isinstance(node.func, ast.Name):
        return node.func.id
    elif isinstance(node.func, ast.Attribute):
        parts = []
        current = node.func
        while isinstance(current, ast.Attribute):
            parts.append(current.attr)
            current = current.value
        if isinstance(current, ast.Name):
            parts.append(current.id)
            return ".".join(reversed(parts))
    return None


def analyze_python_repo(root_path: str) -> list[dict[str, Any]]:
    """
    Walk a directory and analyze every .py file found.

    Returns a list of per-file analysis results.
    """
    results = []
    for dirpath, dirnames, filenames in os.walk(root_path):
        # Skip virtual environments and hidden folders
        dirnames[:] = [
            d for d in dirnames
            if d not in {"venv", ".venv", "node_modules", "__pycache__", ".git"}
        ]
        for filename in filenames:
            if filename.endswith(".py"):
                full_path = os.path.join(dirpath, filename)
                results.append(analyze_python_file(full_path))
    return results