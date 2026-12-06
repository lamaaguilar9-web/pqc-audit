"""Deterministic file enumeration, language/config classification, and test-path tagging."""

from __future__ import annotations

import os
from dataclasses import dataclass
from pathlib import Path
from typing import List, Optional

SKIP_DIRS = frozenset({
    ".git",
    ".hg",
    ".svn",
    "node_modules",
    "vendor",
    "third_party",
    "target",
    "dist",
    "build",
    ".venv",
    "venv",
    "__pycache__",
    ".pytest_cache",
    ".mypy_cache",
    "out",
    "cache",
})

TEST_DIR_NAMES = frozenset({
    "test",
    "tests",
    "__tests__",
    "fixtures",
    "spec",
    "specs",
    "mocks",
})

CODE_EXTENSIONS = {
    ".sol": "solidity",
    ".rs": "rust",
    ".ts": "javascript",
    ".tsx": "javascript",
    ".js": "javascript",
    ".jsx": "javascript",
    ".mjs": "javascript",
    ".cjs": "javascript",
    ".py": "python",
    ".go": "go",
}

MAX_FILE_BYTES = 2 * 1024 * 1024  # 2 MiB guard


@dataclass(frozen=True)
class CandidateFile:
    abs_path: Path
    rel_path: str  # POSIX relative path
    kind: str  # "code" | "config"
    language: str  # solidity, rust, javascript, python, go, nginx, openssl, envoy, terraform
    test_only: bool


def is_test_path(rel_path: str) -> bool:
    """Return True if repo-relative POSIX path matches documented test/fixture conventions."""
    parts = [p.lower() for p in rel_path.split("/")]
    name = parts[-1]
    if any(p in TEST_DIR_NAMES for p in parts[:-1]):
        return True
    if name.endswith((".t.sol", ".s.sol", "_test.go", ".d.ts")):
        return True
    if name.startswith("test_") and name.endswith(".py"):
        return True
    if any(
        name.endswith(suffix)
        for suffix in (".test.ts", ".test.tsx", ".test.js", ".test.jsx", ".spec.ts", ".spec.js")
    ):
        return True
    return False


def classify_file(abs_path: Path, rel_path: str) -> Optional[CandidateFile]:
    """Classify a candidate file into supported code or config format."""
    name_lower = abs_path.name.lower()
    suffix = abs_path.suffix.lower()

    # Skip TypeScript declaration files from production alerts (tagged test_only or skipped)
    if name_lower.endswith(".d.ts"):
        return None

    # Code files
    if suffix in CODE_EXTENSIONS:
        return CandidateFile(
            abs_path=abs_path,
            rel_path=rel_path,
            kind="code",
            language=CODE_EXTENSIONS[suffix],
            test_only=is_test_path(rel_path),
        )

    # Terraform HCL
    if suffix == ".tf":
        return CandidateFile(
            abs_path=abs_path,
            rel_path=rel_path,
            kind="config",
            language="terraform",
            test_only=is_test_path(rel_path),
        )

    # OpenSSL config
    if ("openssl" in name_lower and suffix in (".cnf", ".conf")) or name_lower == "openssl.cnf":
        return CandidateFile(
            abs_path=abs_path,
            rel_path=rel_path,
            kind="config",
            language="openssl",
            test_only=is_test_path(rel_path),
        )

    # Nginx config
    if (
        name_lower == "nginx.conf"
        or "nginx" in rel_path.lower()
        and suffix in (".conf", ".nginx")
        or suffix == ".nginx"
    ):
        return CandidateFile(
            abs_path=abs_path,
            rel_path=rel_path,
            kind="config",
            language="nginx",
            test_only=is_test_path(rel_path),
        )

    # Envoy YAML/JSON (quick sniff of filename or extension; content marker verified in parser)
    if suffix in (".yaml", ".yml", ".json") and (
        "envoy" in rel_path.lower() or "tls" in name_lower or "proxy" in name_lower
    ):
        return CandidateFile(
            abs_path=abs_path,
            rel_path=rel_path,
            kind="config",
            language="envoy",
            test_only=is_test_path(rel_path),
        )

    return None


def enumerate_files(root: Path) -> List[CandidateFile]:
    """Deterministically enumerate supported files under root."""
    root = root.resolve()
    results: List[CandidateFile] = []

    for dirpath, dirnames, filenames in os.walk(root):
        # Prune skipped directories deterministically
        dirnames[:] = sorted(d for d in dirnames if d not in SKIP_DIRS)
        for fname in sorted(filenames):
            abs_p = Path(dirpath) / fname
            if abs_p.is_symlink():
                continue
            try:
                if abs_p.stat().st_size > MAX_FILE_BYTES:
                    continue
            except OSError:
                continue
            rel_p = abs_p.relative_to(root).as_posix()
            candidate = classify_file(abs_p, rel_p)
            if candidate is not None:
                results.append(candidate)

    results.sort(key=lambda c: c.rel_path)
    return results
