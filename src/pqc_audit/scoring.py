"""Deterministic A-F PQC readiness scoring rubric."""

from __future__ import annotations

from typing import Iterable, List, Set

from .models import Finding, ScoreResult

WEIGHTS = {
    "KEX-CRIT": (10, 40),  # (penalty per distinct exposure, category cap)
    "CFG-HIGH": (8, 32),
    "SIG-HIGH": (6, 30),
    "SIG-MED": (3, 12),
}


def grade_from_score(score: int) -> str:
    if score >= 90:
        return "A"
    if score >= 75:
        return "B"
    if score >= 60:
        return "C"
    if score >= 40:
        return "D"
    if score >= 20:
        return "E"
    return "F"


def compute_score(findings: Iterable[Finding], prod_files_scanned: int) -> ScoreResult:
    """Compute deterministic score over observed production evidence."""
    all_findings: List[Finding] = list(findings)

    if prod_files_scanned == 0:
        return ScoreResult(
            assessed=False,
            score=None,
            grade="Not assessed",
            test_only_count=sum(1 for f in all_findings if f.test_only),
        )

    seen: dict[str, Set[tuple]] = {k: set() for k in WEIGHTS}
    info_count = 0
    inventory_count = 0
    test_only_count = 0
    hybrid_downgrades = 0

    for f in all_findings:
        if f.test_only:
            test_only_count += 1
            continue
        if f.hybrid_detected:
            hybrid_downgrades += 1
        if f.exposure_class in seen:
            seen[f.exposure_class].add(f.dedup_key())
        elif f.exposure_class == "INFO":
            info_count += 1
        else:
            inventory_count += 1

    penalties: dict[str, int] = {}
    total_penalty = 0
    for cls, (weight, cap) in WEIGHTS.items():
        raw = len(seen[cls]) * weight
        capped = min(raw, cap)
        penalties[cls] = capped
        total_penalty += capped

    final_score = max(0, min(100, 100 - total_penalty))
    return ScoreResult(
        assessed=True,
        score=final_score,
        grade=grade_from_score(final_score),
        kex_crit_count=len(seen["KEX-CRIT"]),
        cfg_high_count=len(seen["CFG-HIGH"]),
        sig_high_count=len(seen["SIG-HIGH"]),
        sig_med_count=len(seen["SIG-MED"]),
        info_count=info_count,
        inventory_count=inventory_count,
        test_only_count=test_only_count,
        hybrid_downgrades=hybrid_downgrades,
        penalties=penalties,
    )
