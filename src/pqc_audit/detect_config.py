"""Structured configuration parsers for Nginx, OpenSSL, Envoy (YAML/JSON), and Terraform HCL."""

from __future__ import annotations

import json
import re
from typing import Any, List, Tuple

import yaml

from .lex_utils import line_number_at, line_snippet, strip_hash_comments
from .models import CoverageNote, Finding
from .rules import RULES

HYBRID_TLS_GROUPS = frozenset({
    "x25519mlkem768",
    "secp256r1mlkem768",
    "secp384r1mlkem1024",
    "x25519kyber768draft00",
})

CLASSICAL_TLS_GROUPS = frozenset({
    "x25519",
    "x448",
    "prime256v1",
    "p-256",
    "secp256r1",
    "secp384r1",
    "p-384",
    "secp521r1",
    "p-521",
})

# Pinned AWS/CloudFront/API Gateway TLS policy table (pq_hybrid: True | False | None)
TERRAFORM_TLS_POLICIES: dict[str, bool | None] = {
    "ELBSecurityPolicy-2016-08": False,
    "ELBSecurityPolicy-TLS-1-2-2017-01": False,
    "ELBSecurityPolicy-TLS-1-2-Ext-2018-06": False,
    "ELBSecurityPolicy-FS-1-2-Res-2020-10": False,
    "ELBSecurityPolicy-TLS13-1-2-2021-06": False,
    "ELBSecurityPolicy-TLS13-1-2-Res-2021-06": False,
    "ELBSecurityPolicy-TLS13-1-2-PQ-2025-09": True,
    "ELBSecurityPolicy-TLS13-1-2-Res-PQ-2025-09": True,
    "TLSv1.2_2021": False,
    "TLS_1_2": False,
}


def _mk_cfg(
    rule_id: str,
    path: str,
    line: int,
    raw_lines: Tuple[str, ...],
    test_only: bool,
    primitive_name: str,
    exposure_class: str,
    threat_model: str,
    protocol_version: str | None = None,
    named_groups: Tuple[str, ...] = (),
    hybrid_detected: bool = False,
) -> Finding:
    spec = RULES[rule_id]
    return Finding(
        rule_id=rule_id,
        language=spec.language,
        primitive_name=primitive_name,
        cbom_asset_type="protocol",
        cbom_primitive="key-agree",
        exposure_class=exposure_class,
        threat_model=threat_model,
        usage="key-establishment",
        exposure_state="unknown",
        path=path,
        line=line,
        confidence=0.95,
        test_only=test_only,
        source_evidence=line_snippet(raw_lines, line),
        nist_mapping=spec.nist_mapping,
        recommendation=spec.recommendation,
        protocol_version=protocol_version,
        named_groups=named_groups,
        hybrid_detected=hybrid_detected,
    )


def _normalize_group(tok: str) -> str:
    return tok.strip().lstrip("-?*").lower()


# ---------------------------------------------------------------------------
# Nginx (PQC-INF-001)
# ---------------------------------------------------------------------------
def scan_nginx(path: str, text: str, test_only: bool) -> Tuple[List[Finding], List[CoverageNote]]:
    findings: List[Finding] = []
    notes: List[CoverageNote] = []
    raw_lines = tuple(text.splitlines())
    clean = strip_hash_comments(text)

    has_ssl = bool(re.search(r"\b(?:ssl_certificate|listen\s+[^;]*\bssl\b)", clean))
    if not has_ssl:
        return findings, notes

    # ssl_ecdh_curve <tokens>;
    for m in re.finditer(r"\bssl_ecdh_curve\s+([^;]+);", clean):
        ln = line_number_at(clean, m.start())
        val = m.group(1).strip()
        if val.lower() == "auto":
            notes.append(CoverageNote(path=path, reason="unknown_tls_default", detail="ssl_ecdh_curve auto (runtime-dependent)"))
            continue
        groups = [g.strip() for g in re.split(r"[:\s]+", val) if g.strip()]
        norm = {_normalize_group(g) for g in groups}
        if norm & HYBRID_TLS_GROUPS:
            findings.append(
                _mk_cfg(
                    "PQC-INF-001",
                    path,
                    ln,
                    raw_lines,
                    test_only,
                    primitive_name="TLS-1.3-Hybrid-PQ",
                    exposure_class="NONE",
                    threat_model="NONE",
                    protocol_version="1.3",
                    named_groups=tuple(groups),
                    hybrid_detected=True,
                )
            )
        elif norm & CLASSICAL_TLS_GROUPS:
            findings.append(
                _mk_cfg(
                    "PQC-INF-001",
                    path,
                    ln,
                    raw_lines,
                    test_only,
                    primitive_name="TLS-Classical-ECDH",
                    exposure_class="CFG-HIGH",
                    threat_model="HNDL",
                    named_groups=tuple(groups),
                )
            )

    # ssl_protocols <tokens>;
    for m in re.finditer(r"\bssl_protocols\s+([^;]+);", clean):
        ln = line_number_at(clean, m.start())
        protos = [p.strip() for p in m.group(1).split() if p.strip()]
        if "TLSv1.3" not in protos and protos:
            findings.append(
                _mk_cfg(
                    "PQC-INF-001",
                    path,
                    ln,
                    raw_lines,
                    test_only,
                    primitive_name="TLS-No-1.3",
                    exposure_class="CFG-HIGH",
                    threat_model="HNDL",
                    protocol_version=",".join(protos),
                )
            )

    return findings, notes


# ---------------------------------------------------------------------------
# OpenSSL conf (PQC-INF-002)
# ---------------------------------------------------------------------------
def scan_openssl(path: str, text: str, test_only: bool) -> Tuple[List[Finding], List[CoverageNote]]:
    findings: List[Finding] = []
    notes: List[CoverageNote] = []
    raw_lines = tuple(text.splitlines())
    clean = strip_hash_comments(text)

    for m in re.finditer(r"(?im)^\s*(?:Groups|Curves)\s*=\s*(.+)$", clean):
        ln = line_number_at(clean, m.start())
        val = m.group(1).strip()
        if val.upper() == "DEFAULT":
            notes.append(CoverageNote(path=path, reason="unknown_tls_default", detail="OpenSSL Groups=DEFAULT"))
            continue
        groups = [g.strip() for g in re.split(r"[:,\s]+", val) if g.strip()]
        norm = {_normalize_group(g) for g in groups}
        if norm & HYBRID_TLS_GROUPS:
            findings.append(
                _mk_cfg(
                    "PQC-INF-002",
                    path,
                    ln,
                    raw_lines,
                    test_only,
                    primitive_name="OpenSSL-TLS-Hybrid-PQ",
                    exposure_class="NONE",
                    threat_model="NONE",
                    protocol_version="1.3",
                    named_groups=tuple(groups),
                    hybrid_detected=True,
                )
            )
        elif norm & CLASSICAL_TLS_GROUPS:
            findings.append(
                _mk_cfg(
                    "PQC-INF-002",
                    path,
                    ln,
                    raw_lines,
                    test_only,
                    primitive_name="OpenSSL-TLS-Classical",
                    exposure_class="CFG-HIGH",
                    threat_model="HNDL",
                    named_groups=tuple(groups),
                )
            )

    return findings, notes


# ---------------------------------------------------------------------------
# Envoy YAML/JSON (PQC-INF-003)
# ---------------------------------------------------------------------------
def _walk_envoy_ecdh(obj: Any, out: List[List[str]]) -> None:
    if isinstance(obj, dict):
        if "common_tls_context" in obj and isinstance(obj["common_tls_context"], dict):
            params = obj["common_tls_context"].get("tls_params")
            if isinstance(params, dict) and isinstance(params.get("ecdh_curves"), list):
                out.append([str(x) for x in params["ecdh_curves"]])
        for v in obj.values():
            _walk_envoy_ecdh(v, out)
    elif isinstance(obj, list):
        for item in obj:
            _walk_envoy_ecdh(item, out)


def scan_envoy(path: str, text: str, test_only: bool) -> Tuple[List[Finding], List[CoverageNote]]:
    findings: List[Finding] = []
    notes: List[CoverageNote] = []
    raw_lines = tuple(text.splitlines())

    # Require Envoy marker before treating generic YAML/JSON as Envoy
    if not any(
        marker in text
        for marker in (
            "static_resources",
            "envoy.extensions.transport_sockets.tls.v3",
            "common_tls_context",
        )
    ):
        return findings, notes

    try:
        data = json.loads(text) if path.endswith(".json") else yaml.safe_load(text)
    except Exception as exc:
        notes.append(CoverageNote(path=path, reason="parse_error", detail=f"YAML/JSON parse error: {exc}"))
        return findings, notes

    curves_lists: List[List[str]] = []
    _walk_envoy_ecdh(data, curves_lists)
    if not curves_lists:
        notes.append(CoverageNote(path=path, reason="unknown_tls_default", detail="Envoy ecdh_curves omitted (runtime default)"))
        return findings, notes

    m_line = re.search(r"\becdh_curves\b", text)
    ln = line_number_at(text, m_line.start()) if m_line else 1

    for curves in curves_lists:
        norm = {_normalize_group(c) for c in curves}
        if norm & HYBRID_TLS_GROUPS:
            findings.append(
                _mk_cfg(
                    "PQC-INF-003",
                    path,
                    ln,
                    raw_lines,
                    test_only,
                    primitive_name="Envoy-TLS-Hybrid-PQ",
                    exposure_class="NONE",
                    threat_model="NONE",
                    protocol_version="1.3",
                    named_groups=tuple(curves),
                    hybrid_detected=True,
                )
            )
        elif norm & CLASSICAL_TLS_GROUPS:
            findings.append(
                _mk_cfg(
                    "PQC-INF-003",
                    path,
                    ln,
                    raw_lines,
                    test_only,
                    primitive_name="Envoy-TLS-Classical",
                    exposure_class="CFG-HIGH",
                    threat_model="HNDL",
                    named_groups=tuple(curves),
                )
            )

    return findings, notes


# ---------------------------------------------------------------------------
# Terraform HCL (PQC-INF-004)
# ---------------------------------------------------------------------------
def scan_terraform(path: str, text: str, test_only: bool) -> Tuple[List[Finding], List[CoverageNote]]:
    findings: List[Finding] = []
    notes: List[CoverageNote] = []
    raw_lines = tuple(text.splitlines())
    clean = strip_hash_comments(text)

    # Match resource blocks for AWS LB/CloudFront/APIGW & Cloudflare
    for res in re.finditer(
        r'resource\s+"(aws_lb_listener|aws_alb_listener|aws_cloudfront_distribution|aws_api_gateway_domain_name|cloudflare_zone_settings_override|cloudflare_zone_setting)"\s+"[^"]+"\s*\{',
        clean,
    ):
        res_type = res.group(1)
        start = res.end()
        # Scan balanced braces for this resource block
        depth = 1
        i = start
        while i < len(clean) and depth > 0:
            if clean[i] == "{":
                depth += 1
            elif clean[i] == "}":
                depth -= 1
            i += 1
        body = clean[start:i]

        if res_type in ("aws_lb_listener", "aws_alb_listener", "aws_cloudfront_distribution", "aws_api_gateway_domain_name"):
            key_pat = r"\b(ssl_policy|minimum_protocol_version|security_policy)\s*=\s*([^\n]+)"
            for m in re.finditer(key_pat, body):
                val = m.group(2).strip()
                ln = line_number_at(clean, start + m.start())
                if val.startswith(("var.", "local.")):
                    notes.append(CoverageNote(path=path, reason="unresolved_variable", detail=f"{res_type}.{m.group(1)}={val}"))
                    continue
                lit = re.match(r'^"([^"]+)"$', val)
                if not lit:
                    continue
                policy = lit.group(1)
                status = TERRAFORM_TLS_POLICIES.get(policy)
                if status is False:
                    findings.append(
                        _mk_cfg(
                            "PQC-INF-004",
                            path,
                            ln,
                            raw_lines,
                            test_only,
                            primitive_name=f"Terraform-{policy}",
                            exposure_class="CFG-HIGH",
                            threat_model="HNDL",
                            protocol_version=policy,
                        )
                    )
                elif status is True:
                    findings.append(
                        _mk_cfg(
                            "PQC-INF-004",
                            path,
                            ln,
                            raw_lines,
                            test_only,
                            primitive_name=f"Terraform-{policy}",
                            exposure_class="NONE",
                            threat_model="NONE",
                            protocol_version=policy,
                            hybrid_detected=True,
                        )
                    )
                else:
                    notes.append(CoverageNote(path=path, reason="unknown_tls_policy", detail=f"Unlisted policy: {policy}"))

        elif res_type in ("cloudflare_zone_settings_override", "cloudflare_zone_setting"):
            m = re.search(r'\btls_1_3\s*=\s*"([^"]+)"', body)
            if m:
                ln = line_number_at(clean, start + m.start())
                if m.group(1).lower() == "off":
                    findings.append(
                        _mk_cfg(
                            "PQC-INF-004",
                            path,
                            ln,
                            raw_lines,
                            test_only,
                            primitive_name="Cloudflare-TLS13-Off",
                            exposure_class="CFG-HIGH",
                            threat_model="HNDL",
                            protocol_version="TLSv1.2",
                        )
                    )

    return findings, notes


def scan_config_file(path: str, language: str, text: str, test_only: bool) -> Tuple[List[Finding], List[CoverageNote]]:
    """Dispatch configuration file to structured parser."""
    if language == "nginx":
        return scan_nginx(path, text, test_only)
    if language == "openssl":
        return scan_openssl(path, text, test_only)
    if language == "envoy":
        return scan_envoy(path, text, test_only)
    if language == "terraform":
        return scan_terraform(path, text, test_only)
    return [], []
