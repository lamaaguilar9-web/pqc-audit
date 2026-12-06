"""Core normalized data models for pqc-audit."""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import List, Optional


@dataclass(frozen=True)
class Finding:
    """Normalized, deterministic cryptographic finding."""

    rule_id: str
    language: str
    primitive_name: str
    cbom_asset_type: str  # "algorithm" | "protocol"
    cbom_primitive: str  # CycloneDX 1.6 enum: signature, pke, key-agree, kem, ae, block-cipher, hash, other, unknown
    exposure_class: str  # KEX-CRIT | CFG-HIGH | SIG-HIGH | SIG-MED | INFO | NONE
    threat_model: str  # HNDL | FORGERY_AT_CRQC | NONE
    usage: str  # key-establishment | encryption | signature | hash | symmetric | unknown
    exposure_state: str  # ephemeral | long-lived | onchain-public | unknown
    path: str  # Repo-relative POSIX path
    line: int
    confidence: float  # 0.0 - 1.0
    test_only: bool
    source_evidence: str
    nist_mapping: str
    recommendation: str
    crypto_functions: tuple[str, ...] = ()
    curve: Optional[str] = None
    parameter_set: Optional[str] = None
    mode: Optional[str] = None
    padding: Optional[str] = None
    nist_quantum_security_level: Optional[int] = None
    classical_security_level: Optional[int] = None
    hybrid_detected: bool = False
    conditional: bool = False
    protocol_version: Optional[str] = None
    named_groups: tuple[str, ...] = ()

    def sort_key(self) -> tuple:
        return (self.path, self.line, self.rule_id, self.primitive_name)

    def dedup_key(self) -> tuple:
        return (self.rule_id, self.path, self.primitive_name, self.exposure_class)


@dataclass(frozen=True)
class CoverageNote:
    """Explicit limitation, skipped/unparseable file, or unresolved config note."""

    path: str
    reason: str
    detail: str

    def sort_key(self) -> tuple:
        return (self.path, self.reason, self.detail)


@dataclass
class ScoreResult:
    """Deterministic A-F readiness score and breakdown."""

    assessed: bool
    score: Optional[int]
    grade: str  # "A".."F" or "Not assessed"
    kex_crit_count: int = 0
    cfg_high_count: int = 0
    sig_high_count: int = 0
    sig_med_count: int = 0
    info_count: int = 0
    inventory_count: int = 0
    test_only_count: int = 0
    hybrid_downgrades: int = 0
    penalties: dict = field(default_factory=dict)


@dataclass
class ScanReport:
    """Complete scan output container."""

    findings: List[Finding]
    coverage_notes: List[CoverageNote]
    files_scanned: int
    prod_files_scanned: int
    test_files_scanned: int
    score: ScoreResult
