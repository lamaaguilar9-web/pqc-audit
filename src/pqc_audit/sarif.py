"""Deterministic SARIF 2.1.0 emitter for GitHub Code Scanning."""

from __future__ import annotations

import json
from typing import Any, Dict, List

from . import __version__
from .models import Finding, ScanReport
from .rules import RULES

SARIF_LEVEL = {
    "KEX-CRIT": "error",
    "CFG-HIGH": "error",
    "SIG-HIGH": "warning",
    "SIG-MED": "note",
}


def build_sarif(report: ScanReport) -> Dict[str, Any]:
    """Build SARIF 2.1.0 document containing actionable production findings only."""
    actionable: List[Finding] = []
    seen_locs: set[tuple[str, str, int]] = set()
    for f in sorted(report.findings, key=lambda x: x.sort_key()):
        if f.test_only or f.exposure_class not in SARIF_LEVEL:
            continue
        loc_key = (f.rule_id, f.path, int(f.line))
        if loc_key not in seen_locs:
            seen_locs.add(loc_key)
            actionable.append(f)

    used_rule_ids = sorted({f.rule_id for f in actionable})
    rules_payload: List[Dict[str, Any]] = []
    for rid in used_rule_ids:
        spec = RULES[rid]
        rules_payload.append(
            {
                "id": spec.rule_id,
                "name": spec.name,
                "shortDescription": {"text": spec.short_description},
                "help": {
                    "text": f"NIST Mapping: {spec.nist_mapping}. {spec.recommendation}",
                },
                "properties": {
                    "tags": ["security", "cryptography", "post-quantum", spec.language],
                },
            }
        )

    results_payload: List[Dict[str, Any]] = []
    for f in actionable:
        level = SARIF_LEVEL[f.exposure_class]
        msg = (
            f"[{f.exposure_class} | {f.threat_model}] Detected {f.primitive_name} "
            f"(usage: {f.usage}, exposure: {f.exposure_state}). "
            f"Target: {f.nist_mapping}. {f.recommendation}"
        )
        results_payload.append(
            {
                "ruleId": f.rule_id,
                "level": level,
                "message": {"text": msg},
                "locations": [
                    {
                        "physicalLocation": {
                            "artifactLocation": {"uri": f.path},
                            "region": {"startLine": int(f.line)},
                        }
                    }
                ],
                "properties": {
                    "exposure_class": f.exposure_class,
                    "threat_model": f.threat_model,
                    "usage": f.usage,
                    "exposure_state": f.exposure_state,
                    "nist_mapping": f.nist_mapping,
                    "hybrid_detected": f.hybrid_detected,
                    "confidence": f.confidence,
                },
            }
        )

    return {
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": [
            {
                "tool": {
                    "driver": {
                        "name": "pqc-audit",
                        "version": __version__,
                        "informationUri": "https://sentinelfleet.tech",
                        "rules": rules_payload,
                    }
                },
                "results": results_payload,
            }
        ],
    }


def dumps_sarif(report: ScanReport) -> str:
    """Serialize SARIF 2.1.0 to deterministic formatted JSON."""
    return json.dumps(build_sarif(report), indent=2, ensure_ascii=False) + "\n"
