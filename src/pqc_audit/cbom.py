"""Deterministic CycloneDX 1.6 CBOM emitter."""

from __future__ import annotations

import hashlib
import json
import re
import uuid
from collections import defaultdict
from typing import Any, Dict, List, Tuple

from . import __version__
from .models import Finding, ScanReport

_EXPOSURE_RANK: Dict[str, int] = {
    "KEX-CRIT": 5,
    "CFG-HIGH": 4,
    "SIG-HIGH": 3,
    "SIG-MED": 2,
    "INFO": 1,
    "NONE": 0,
}


def _slug(value: str) -> str:
    return re.sub(r"[^a-z0-9._-]+", "-", value.lower()).strip("-") or "unknown"


def _deterministic_serial(findings: List[Finding]) -> str:
    """Generate a deterministic RFC 4122 lowercase urn:uuid from sorted findings."""
    payload = "|".join(
        f"{f.path}:{f.line}:{f.rule_id}:{f.primitive_name}:{f.exposure_class}:{f.test_only}"
        for f in findings
    )
    digest = hashlib.sha256(payload.encode("utf-8")).hexdigest()
    uid = uuid.uuid5(uuid.NAMESPACE_URL, f"https://sentinelfleet.tech/pqc-audit/{digest}")
    return f"urn:uuid:{str(uid).lower()}"


def build_cbom(report: ScanReport) -> Dict[str, Any]:
    """Build a schema-compliant, byte-deterministic CycloneDX 1.6 CBOM dictionary."""
    sorted_findings = sorted(report.findings, key=lambda f: f.sort_key())

    grouped: Dict[Tuple, List[Finding]] = defaultdict(list)
    for f in sorted_findings:
        key = (
            f.cbom_asset_type,
            f.primitive_name,
            f.cbom_primitive,
            f.curve or "",
            f.parameter_set or "",
        )
        grouped[key].append(f)

    components: List[Dict[str, Any]] = []
    extra_group_components: Dict[str, Dict[str, Any]] = {}

    for idx, key in enumerate(sorted(grouped.keys()), start=1):
        asset_type, prim_name, cbom_prim, curve, param_set = key
        all_items = grouped[key]
        prod_items = [i for i in all_items if not i.test_only]
        test_items = [i for i in all_items if i.test_only]

        # Prefer production occurrences when an asset is present in production (avoids duplicate prod/test CBOM components)
        if prod_items:
            test_only = False
            items = prod_items
        else:
            test_only = True
            items = test_items

        rep = max(
            items,
            key=lambda x: (_EXPOSURE_RANK.get(x.exposure_class, 0), float(x.confidence)),
        )

        scope_tag = "test" if test_only else "prod"
        bom_ref = f"crypto/{asset_type}/{_slug(prim_name)}-{scope_tag}@{idx}"

        occurrences = [
            {
                "location": item.path,
                "line": int(item.line),
            }
            for item in items
        ]

        # Collect distinct rule IDs, threat models, and exposure states deterministically
        rule_ids = sorted({i.rule_id for i in items})
        threat_models = sorted({i.threat_model for i in items})
        exposure_states = sorted({i.exposure_state for i in items})
        usages = sorted({i.usage for i in items})

        properties: List[Dict[str, str]] = [
            {"name": "pqc-audit:rule_id", "value": ",".join(rule_ids)},
            {"name": "pqc-audit:exposure_class", "value": rep.exposure_class},
            {"name": "pqc-audit:threat_model", "value": ",".join(threat_models)},
            {"name": "pqc-audit:usage", "value": ",".join(usages)},
            {"name": "pqc-audit:exposure_state", "value": ",".join(exposure_states)},
            {"name": "pqc-audit:nist_mapping", "value": rep.nist_mapping},
            {"name": "pqc-audit:test_only", "value": "true" if test_only else "false"},
            {"name": "pqc-audit:hybrid_detected", "value": "true" if rep.hybrid_detected else "false"},
        ]
        if prod_items and test_items:
            properties.append({"name": "pqc-audit:test_occurrences", "value": str(len(test_items))})

        crypto_props: Dict[str, Any] = {"assetType": asset_type}

        if asset_type == "algorithm":
            alg_props: Dict[str, Any] = {
                "primitive": cbom_prim,
            }
            if param_set:
                alg_props["parameterSetIdentifier"] = str(param_set)
            if curve:
                alg_props["curve"] = curve
            if rep.mode:
                alg_props["mode"] = rep.mode
            if rep.padding:
                alg_props["padding"] = rep.padding
            if rep.crypto_functions:
                alg_props["cryptoFunctions"] = list(rep.crypto_functions)
            if rep.nist_quantum_security_level is not None:
                alg_props["nistQuantumSecurityLevel"] = int(rep.nist_quantum_security_level)
            if rep.classical_security_level is not None:
                alg_props["classicalSecurityLevel"] = int(rep.classical_security_level)
            crypto_props["algorithmProperties"] = alg_props

        elif asset_type == "protocol":
            proto_props: Dict[str, Any] = {"type": "tls"}
            if rep.protocol_version:
                proto_props["version"] = rep.protocol_version
            # Model named TLS groups as linked algorithm components via cryptoRefArray
            group_refs: List[str] = []
            for grp in sorted(set(rep.named_groups)):
                g_ref = f"crypto/algorithm/tls-group-{_slug(grp)}"
                group_refs.append(g_ref)
                if g_ref not in extra_group_components:
                    is_pq = "mlkem" in grp.lower() or "kyber" in grp.lower()
                    extra_group_components[g_ref] = {
                        "type": "cryptographic-asset",
                        "bom-ref": g_ref,
                        "name": grp,
                        "cryptoProperties": {
                            "assetType": "algorithm",
                            "algorithmProperties": {
                                "primitive": "kem" if is_pq else "key-agree",
                                "nistQuantumSecurityLevel": 3 if is_pq else 0,
                            },
                        },
                    }
            if group_refs:
                proto_props["cryptoRefArray"] = group_refs
            crypto_props["protocolProperties"] = proto_props

        component: Dict[str, Any] = {
            "type": "cryptographic-asset",
            "bom-ref": bom_ref,
            "name": prim_name,
            "cryptoProperties": crypto_props,
            "evidence": {
                "identity": [
                    {
                        "field": "name",
                        "confidence": float(rep.confidence),
                        "methods": [
                            {
                                "technique": "source-code-analysis",
                                "confidence": float(rep.confidence),
                            }
                        ],
                    }
                ],
                "occurrences": occurrences,
            },
            "properties": properties,
        }
        if test_only:
            component["scope"] = "excluded"

        components.append(component)

    # Append referenced TLS group algorithm components deterministically
    for g_ref in sorted(extra_group_components.keys()):
        components.append(extra_group_components[g_ref])

    return {
        "$schema": "http://cyclonedx.org/schema/bom-1.6.schema.json",
        "bomFormat": "CycloneDX",
        "specVersion": "1.6",
        "serialNumber": _deterministic_serial(sorted_findings),
        "version": 1,
        "metadata": {
            "tools": {
                "components": [
                    {
                        "type": "application",
                        "name": "pqc-audit",
                        "version": __version__,
                    }
                ]
            }
        },
        "components": components,
    }


def dumps_cbom(report: ScanReport) -> str:
    """Serialize CBOM to deterministic formatted JSON."""
    return json.dumps(build_cbom(report), indent=2, ensure_ascii=False) + "\n"
