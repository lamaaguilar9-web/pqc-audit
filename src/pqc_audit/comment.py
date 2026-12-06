"""Deterministic Pull Request Markdown summary generator with hidden update marker."""

from __future__ import annotations

from typing import List

from . import __version__
from .models import Finding, ScanReport

COMMENT_MARKER = "<!-- pqc-audit-report:v1 -->"


def render_pr_comment(report: ScanReport, max_rows: int = 20) -> str:
    """Render deterministic Markdown summary for GitHub PR comments / Job Summary."""
    s = report.score
    lines: List[str] = [COMMENT_MARKER]

    if not s.assessed:
        lines.append("## PQC Readiness Audit: **Grade: Not assessed**")
        lines.append("")
        lines.append(
            "No supported production source or TLS configuration files were analyzed. "
            "An unassessed repository is **not** awarded an A grade."
        )
    else:
        lines.append(f"## PQC Readiness Audit: **Grade {s.grade}** ({s.score}/100)")
        lines.append("")
        lines.append(
            f"> Observed static evidence across **{report.prod_files_scanned}** production file(s) "
            f"(and {report.test_files_scanned} test/fixture file(s) excluded from penalties). "
            "This score reflects observed cryptographic primitives, not a FIPS certification."
        )

    lines.append("")
    lines.append("### Threat-Model Summary")
    lines.append("| Category | Threat Model | Distinct Exposures | Penalty |")
    lines.append("|---|---|---:|---:|")
    lines.append(
        f"| `KEX-CRIT` (Key Exchange / PKE) | **HNDL** (urgent) | {s.kex_crit_count} | -{s.penalties.get('KEX-CRIT', 0)} |"
    )
    lines.append(
        f"| `CFG-HIGH` (Classical-Only TLS) | **HNDL** (config) | {s.cfg_high_count} | -{s.penalties.get('CFG-HIGH', 0)} |"
    )
    lines.append(
        f"| `SIG-HIGH` (Classical Signatures) | **FORGERY_AT_CRQC** | {s.sig_high_count} | -{s.penalties.get('SIG-HIGH', 0)} |"
    )
    lines.append(
        f"| `SIG-MED` (Agile / Hybrid-Downgraded) | **FORGERY_AT_CRQC** | {s.sig_med_count} | -{s.penalties.get('SIG-MED', 0)} |"
    )
    lines.append(
        f"| `NONE` (AES-256 / SHA-256 / Keccak-256 / Hybrid PASS) | Inventory only | {s.inventory_count} | 0 |"
    )

    actionable: List[Finding] = [
        f
        for f in sorted(report.findings, key=lambda x: x.sort_key())
        if not f.test_only and f.exposure_class in ("KEX-CRIT", "CFG-HIGH", "SIG-HIGH", "SIG-MED")
    ]

    if actionable:
        lines.append("")
        lines.append("### Actionable Production Findings")
        lines.append("| Rule | Class | Threat Model | Location | Primitive | NIST Direction |")
        lines.append("|---|---|---|---|---|---|")
        for f in actionable[:max_rows]:
            loc = f"`{f.path}:{f.line}`"
            lines.append(
                f"| `{f.rule_id}` | `{f.exposure_class}` | `{f.threat_model}` | {loc} | {f.primitive_name} | {f.nist_mapping} |"
            )
        if len(actionable) > max_rows:
            lines.append("")
            lines.append(
                f"*Showing first {max_rows} of {len(actionable)} actionable findings. "
                "See `cbom.json` and `results.sarif` for the complete inventory.*"
            )

    if report.coverage_notes:
        lines.append("")
        lines.append("### Coverage & Unresolved Notes (Not Penalized)")
        for note in sorted(report.coverage_notes, key=lambda n: n.sort_key())[:10]:
            lines.append(f"- `{note.path}` — **{note.reason}**: {note.detail}")

    lines.append("")
    lines.append(
        f"<sub>Generated offline by **pqc-audit v{__version__}** (MIT, zero telemetry). "
        "Need to verify whether your live TLS endpoint actually negotiates `X25519MLKEM768`? "
        "Check live endpoints via [Sentinel Fleet](https://sentinelfleet.tech).</sub>"
    )
    return "\n".join(lines) + "\n"
