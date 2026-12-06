"""CLI entrypoint for pqc-audit."""

from __future__ import annotations

import argparse
import sys
from pathlib import Path
from typing import List

from . import __version__
from .cbom import dumps_cbom
from .comment import render_pr_comment
from .detect_code import scan_code_file
from .detect_config import scan_config_file
from .files import enumerate_files
from .models import CoverageNote, Finding, ScanReport
from .sarif import dumps_sarif
from .scoring import compute_score

GRADE_ORDER = {"A": 0, "B": 1, "C": 2, "D": 3, "E": 4, "F": 5}


def scan_repository(root: Path) -> ScanReport:
    """Run a deterministic offline PQC readiness scan over root."""
    candidates = enumerate_files(root)
    findings: List[Finding] = []
    notes: List[CoverageNote] = []
    prod_files = 0
    test_files = 0

    for cand in candidates:
        try:
            text = cand.abs_path.read_text(encoding="utf-8", errors="replace")
        except OSError as exc:
            notes.append(CoverageNote(path=cand.rel_path, reason="read_error", detail=str(exc)))
            continue

        if cand.test_only:
            test_files += 1
        else:
            prod_files += 1

        if cand.kind == "code":
            f_list, n_list = scan_code_file(cand.rel_path, cand.language, text, cand.test_only)
        else:
            f_list, n_list = scan_config_file(cand.rel_path, cand.language, text, cand.test_only)

        findings.extend(f_list)
        notes.extend(n_list)

    findings.sort(key=lambda f: f.sort_key())
    notes.sort(key=lambda n: n.sort_key())
    score = compute_score(findings, prod_files_scanned=prod_files)

    return ScanReport(
        findings=findings,
        coverage_notes=notes,
        files_scanned=prod_files + test_files,
        prod_files_scanned=prod_files,
        test_files_scanned=test_files,
        score=score,
    )


def main(argv: List[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        prog="pqc-audit",
        description="Deterministic, offline Post-Quantum Cryptography (PQC) readiness scanner.",
    )
    parser.add_argument("--version", action="version", version=f"pqc-audit {__version__}")

    sub = parser.add_subparsers(dest="command", required=True)
    scan_p = sub.add_parser("scan", help="Scan a repository and emit CBOM, SARIF, and PR summary.")
    scan_p.add_argument("path", nargs="?", default=".", help="Repository path to scan (default: .)")
    scan_p.add_argument("--cbom", default="cbom.json", help="Output CycloneDX 1.6 CBOM path")
    scan_p.add_argument("--sarif", default="results.sarif", help="Output SARIF 2.1.0 path")
    scan_p.add_argument("--comment", default="pr-comment.md", help="Output Markdown summary path")
    scan_p.add_argument(
        "--fail-on-grade",
        default="none",
        choices=["none", "B", "C", "D", "E", "F"],
        help="Exit with code 1 if grade is at or worse than this threshold (default: none).",
    )

    args = parser.parse_args(argv)

    if args.command == "scan":
        root = Path(args.path).resolve()
        report = scan_repository(root)

        Path(args.cbom).write_text(dumps_cbom(report), encoding="utf-8")
        Path(args.sarif).write_text(dumps_sarif(report), encoding="utf-8")
        Path(args.comment).write_text(render_pr_comment(report), encoding="utf-8")

        s = report.score
        print(
            f"pqc-audit v{__version__}: Grade={s.grade} Score={s.score} "
            f"ProdFiles={report.prod_files_scanned} TestFiles={report.test_files_scanned} "
            f"Findings={len(report.findings)}"
        )

        if args.fail_on_grade != "none" and s.assessed:
            if GRADE_ORDER.get(s.grade, 0) >= GRADE_ORDER[args.fail_on_grade]:
                return 1

    return 0


if __name__ == "__main__":
    sys.exit(main())
