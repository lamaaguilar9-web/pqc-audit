"""High-confidence code detectors for Solidity, Rust, JS/TS, Python (AST), and Go."""

from __future__ import annotations

import ast
import re
from typing import Dict, List, Set, Tuple

from .lex_utils import line_number_at, line_snippet, strip_c_style
from .models import CoverageNote, Finding
from .rules import RULES


def _mk(
    rule_id: str,
    path: str,
    line: int,
    raw_lines: Tuple[str, ...],
    test_only: bool,
    primitive_name: str,
    cbom_primitive: str,
    usage: str,
    exposure_class: str | None = None,
    threat_model: str | None = None,
    exposure_state: str = "unknown",
    confidence: float = 0.95,
    crypto_functions: Tuple[str, ...] = (),
    curve: str | None = None,
    parameter_set: str | None = None,
    mode: str | None = None,
    padding: str | None = None,
    nist_q_level: int | None = None,
    classical_level: int | None = None,
    hybrid_detected: bool = False,
    conditional: bool = False,
) -> Finding:
    spec = RULES[rule_id]
    return Finding(
        rule_id=rule_id,
        language=spec.language,
        primitive_name=primitive_name,
        cbom_asset_type="algorithm",
        cbom_primitive=cbom_primitive,
        exposure_class=exposure_class or spec.default_exposure_class,
        threat_model=threat_model or spec.default_threat_model,
        usage=usage,
        exposure_state=exposure_state,
        path=path,
        line=line,
        confidence=confidence,
        test_only=test_only,
        source_evidence=line_snippet(raw_lines, line),
        nist_mapping=spec.nist_mapping,
        recommendation=spec.recommendation,
        crypto_functions=crypto_functions,
        curve=curve,
        parameter_set=parameter_set,
        mode=mode,
        padding=padding,
        nist_quantum_security_level=nist_q_level,
        classical_security_level=classical_level,
        hybrid_detected=hybrid_detected,
        conditional=conditional,
    )


# ---------------------------------------------------------------------------
# Solidity (PQC-SOL-001 .. PQC-SOL-007, PQC-INV-002)
# ---------------------------------------------------------------------------
_SOL_IMPORT_TARGETS: Tuple[Tuple[str, re.Pattern[str], Tuple[str, ...]], ...] = (
    ("ecdsa", re.compile(r"(?:^|/)ECDSA\.sol$"), ("ECDSA",)),
    ("sigchecker", re.compile(r"(?:^|/)SignatureChecker\.sol$"), ("SignatureChecker",)),
    ("p256", re.compile(r"(?:^|/)(?:P256|Secp256r1)\.sol$"), ("P256", "Secp256r1")),
    ("rsa", re.compile(r"(?:^|/)(?:RSA|SolRsaVerify)\.sol$"), ("RSA", "SolRsaVerify")),
    ("webauthn", re.compile(r"(?:^|/)WebAuthn\.sol$"), ("WebAuthn",)),
    ("eip712", re.compile(r"(?:^|/)(?:EIP712|EIP712Upgradeable)\.sol$"), ("EIP712", "EIP712Upgradeable")),
)


def _resolve_solidity_imports(no_comments: str) -> Dict[str, Set[str]]:
    """Extract imported symbol aliases for known Solidity cryptography libraries/contracts."""
    aliases: Dict[str, Set[str]] = {key: set() for key, _, _ in _SOL_IMPORT_TARGETS}

    # 1) import {Sym1, Sym2 as Alias} from "path";
    for m in re.finditer(r'import\s*\{([^}]+)\}\s*from\s*["\']([^"\']+)["\']\s*;', no_comments):
        symbols_part, imp_path = m.group(1), m.group(2)
        for key, pat, expected_syms in _SOL_IMPORT_TARGETS:
            if pat.search(imp_path):
                for item in symbols_part.split(","):
                    parts = item.strip().split()
                    if parts and parts[0] in expected_syms:
                        aliases[key].add(parts[-1])

    # 2) import * as Alias from "path";
    for m in re.finditer(r'import\s*\*\s*as\s+([A-Za-z_$][\w$]*)\s+from\s*["\']([^"\']+)["\']\s*;', no_comments):
        ns_alias, imp_path = m.group(1), m.group(2)
        for key, pat, expected_syms in _SOL_IMPORT_TARGETS:
            if pat.search(imp_path):
                for sym in expected_syms:
                    aliases[key].add(f"{ns_alias}.{sym}")

    # 3) import "path" as Alias; or plain import "path";
    for m in re.finditer(r'import\s*["\']([^"\']+)["\'](?:\s+as\s+([A-Za-z_$][\w$]*))?\s*;', no_comments):
        imp_path, ns_alias = m.group(1), m.group(2)
        for key, pat, expected_syms in _SOL_IMPORT_TARGETS:
            if pat.search(imp_path):
                if ns_alias:
                    for sym in expected_syms:
                        aliases[key].add(f"{ns_alias}.{sym}")
                else:
                    aliases[key].update(expected_syms)

    return aliases


def scan_solidity(path: str, text: str, test_only: bool) -> Tuple[List[Finding], List[CoverageNote]]:
    findings: List[Finding] = []
    notes: List[CoverageNote] = []
    seen_rule_lines: Set[Tuple[str, int]] = set()
    raw_lines = tuple(text.splitlines())
    no_comments = strip_c_style(text, strip_strings=False)
    code_only = strip_c_style(text, strip_strings=True)

    def _emit(f: Finding) -> None:
        rl = (f.rule_id, f.line)
        if rl not in seen_rule_lines:
            seen_rule_lines.add(rl)
            findings.append(f)

    aliases = _resolve_solidity_imports(no_comments)
    oz_ecdsa_aliases = aliases["ecdsa"]
    oz_sigchecker_aliases = aliases["sigchecker"]
    p256_aliases = aliases["p256"]
    rsa_aliases = aliases["rsa"]
    webauthn_aliases = aliases["webauthn"]
    eip712_aliases = aliases["eip712"]

    defines_ecdsa_lib = bool(re.search(r"\blibrary\s+ECDSA\b", code_only))
    defines_sigchecker_lib = bool(re.search(r"\blibrary\s+SignatureChecker\b", code_only))
    defines_p256_lib = bool(re.search(r"\blibrary\s+(?:P256|Secp256r1)\b", code_only))
    defines_rsa_lib = bool(re.search(r"\blibrary\s+(?:RSA|SolRsaVerify)\b", code_only))
    defines_webauthn_lib = bool(re.search(r"\blibrary\s+WebAuthn\b", code_only))
    defines_eip712_contract = bool(re.search(r"\b(?:abstract\s+)?contract\s+EIP712(?:Upgradeable)?\b", code_only))
    defines_ecrecover = bool(re.search(r"\bfunction\s+ecrecover\b", code_only))

    # PQC-SOL-001: builtin ecrecover(...) (including inside ECDSA.sol) or Yul precompile 0x01 (0x80 input)
    if not defines_ecrecover:
        for m in re.finditer(r"(?<![.\w])ecrecover\s*\(", code_only):
            ln = line_number_at(code_only, m.start())
            _emit(
                _mk(
                    "PQC-SOL-001",
                    path,
                    ln,
                    raw_lines,
                    test_only,
                    primitive_name="ECDSA-secp256k1",
                    cbom_primitive="signature",
                    usage="signature",
                    exposure_state="onchain-public",
                    crypto_functions=("verify",),
                    curve="secp256k1",
                    nist_q_level=0,
                    classical_level=128,
                )
            )
    for m in re.finditer(r"\bstaticcall\s*\(\s*gas\s*\(\s*\)\s*,\s*(?:0x0*1|1)\s*,[^;)]*\b0x80\b", code_only):
        ln = line_number_at(code_only, m.start())
        _emit(
            _mk(
                "PQC-SOL-001",
                path,
                ln,
                raw_lines,
                test_only,
                primitive_name="ECDSA-secp256k1",
                cbom_primitive="signature",
                usage="signature",
                exposure_state="onchain-public",
                crypto_functions=("verify",),
                curve="secp256k1",
                nist_q_level=0,
                classical_level=128,
            )
        )

    # PQC-SOL-002: OZ/Solady ECDSA.{tryRecover,tryRecoverCalldata,recover,recoverCalldata}
    if oz_ecdsa_aliases and not defines_ecdsa_lib:
        alias_pat = "|".join(re.escape(a) for a in sorted(oz_ecdsa_aliases))
        uses_for_bytes32 = bool(re.search(rf"\busing\s+(?:{alias_pat})\s+for\s+(?:bytes32|\*)\b", code_only))
        for m in re.finditer(
            rf"\b(?:{alias_pat})\s*\.\s*(?:tryRecoverCalldata|tryRecover|recoverCalldata|recover)\s*\(",
            code_only,
        ):
            ln = line_number_at(code_only, m.start())
            _emit(
                _mk(
                    "PQC-SOL-002",
                    path,
                    ln,
                    raw_lines,
                    test_only,
                    primitive_name="ECDSA-secp256k1",
                    cbom_primitive="signature",
                    usage="signature",
                    exposure_state="onchain-public",
                    crypto_functions=("verify",),
                    curve="secp256k1",
                    nist_q_level=0,
                    classical_level=128,
                )
            )
        if uses_for_bytes32:
            for m in re.finditer(r"\.\s*(?:tryRecoverCalldata|tryRecover|recoverCalldata|recover)\s*\(", code_only):
                ln = line_number_at(code_only, m.start())
                _emit(
                    _mk(
                        "PQC-SOL-002",
                        path,
                        ln,
                        raw_lines,
                        test_only,
                        primitive_name="ECDSA-secp256k1",
                        cbom_primitive="signature",
                        usage="signature",
                        exposure_state="onchain-public",
                        crypto_functions=("verify",),
                        curve="secp256k1",
                        nist_q_level=0,
                        classical_level=128,
                    )
                )

    # PQC-SOL-003: SignatureChecker.{isValidSignatureNow*, areValidSignaturesNow} callers
    if oz_sigchecker_aliases and not defines_sigchecker_lib:
        alias_pat = "|".join(re.escape(a) for a in sorted(oz_sigchecker_aliases))
        for m in re.finditer(
            rf"\b(?:{alias_pat})\s*\.\s*(?:isValidSignatureNowCalldata|isValidSignatureNow|isValidERC1271SignatureNowCalldata|isValidERC1271SignatureNow|areValidSignaturesNow)\s*\(",
            code_only,
        ):
            ln = line_number_at(code_only, m.start())
            _emit(
                _mk(
                    "PQC-SOL-003",
                    path,
                    ln,
                    raw_lines,
                    test_only,
                    primitive_name="ECDSA-secp256k1",
                    cbom_primitive="signature",
                    usage="signature",
                    exposure_class="SIG-MED",
                    exposure_state="onchain-public",
                    crypto_functions=("verify",),
                    curve="secp256k1",
                    nist_q_level=0,
                    classical_level=128,
                    conditional=True,
                )
            )

    # PQC-SOL-004: Solidity P256 / secp256r1 library, RIP-7212 (0x100) precompile, and P256.verify* callers
    if defines_p256_lib:
        for m in re.finditer(r"\bfunction\s+(?:verify|verifyNative|verifySolidity|recovery)\s*\(", code_only):
            ln = line_number_at(code_only, m.start())
            _emit(
                _mk(
                    "PQC-SOL-004",
                    path,
                    ln,
                    raw_lines,
                    test_only,
                    primitive_name="ECDSA-P256",
                    cbom_primitive="signature",
                    usage="signature",
                    exposure_state="onchain-public",
                    crypto_functions=("verify",),
                    curve="P-256",
                    nist_q_level=0,
                    classical_level=128,
                )
            )
    for m in re.finditer(r"\bstaticcall\s*\(\s*gas\s*\(\s*\)\s*,\s*0x0*100\s*,", code_only):
        ln = line_number_at(code_only, m.start())
        _emit(
            _mk(
                "PQC-SOL-004",
                path,
                ln,
                raw_lines,
                test_only,
                primitive_name="ECDSA-P256",
                cbom_primitive="signature",
                usage="signature",
                exposure_state="onchain-public",
                crypto_functions=("verify",),
                curve="P-256",
                nist_q_level=0,
                classical_level=128,
            )
        )
    if p256_aliases and not defines_p256_lib:
        p256_pat = "|".join(re.escape(a) for a in sorted(p256_aliases))
        for m in re.finditer(
            rf"\b(?:{p256_pat})\s*\.\s*(?:verifyNative|verifySolidity|verify|recovery)\s*\(",
            code_only,
        ):
            ln = line_number_at(code_only, m.start())
            _emit(
                _mk(
                    "PQC-SOL-004",
                    path,
                    ln,
                    raw_lines,
                    test_only,
                    primitive_name="ECDSA-P256",
                    cbom_primitive="signature",
                    usage="signature",
                    exposure_state="onchain-public",
                    crypto_functions=("verify",),
                    curve="P-256",
                    nist_q_level=0,
                    classical_level=128,
                )
            )

    # PQC-SOL-005: Solidity RSA (PKCS#1 v1.5 / RFC 8017) library and callers
    if defines_rsa_lib:
        for m in re.finditer(r"\bfunction\s+(?:pkcs1Sha256Raw|pkcs1Sha256|pkcs1)\s*\(", code_only):
            ln = line_number_at(code_only, m.start())
            _emit(
                _mk(
                    "PQC-SOL-005",
                    path,
                    ln,
                    raw_lines,
                    test_only,
                    primitive_name="RSA",
                    cbom_primitive="signature",
                    usage="signature",
                    exposure_state="onchain-public",
                    crypto_functions=("verify",),
                    padding="PKCS1v15",
                    nist_q_level=0,
                    classical_level=112,
                )
            )
    if rsa_aliases and not defines_rsa_lib:
        rsa_pat = "|".join(re.escape(a) for a in sorted(rsa_aliases))
        for m in re.finditer(
            rf"\b(?:{rsa_pat})\s*\.\s*(?:pkcs1Sha256Raw|pkcs1Sha256|pkcs1|verify)\s*\(",
            code_only,
        ):
            ln = line_number_at(code_only, m.start())
            _emit(
                _mk(
                    "PQC-SOL-005",
                    path,
                    ln,
                    raw_lines,
                    test_only,
                    primitive_name="RSA",
                    cbom_primitive="signature",
                    usage="signature",
                    exposure_state="onchain-public",
                    crypto_functions=("verify",),
                    padding="PKCS1v15",
                    nist_q_level=0,
                    classical_level=112,
                )
            )

    # PQC-SOL-006: Solidity WebAuthn (ES256 / P-256 passkey assertion verification) library and callers
    if defines_webauthn_lib:
        for m in re.finditer(r"\bfunction\s+verify\s*\(", code_only):
            ln = line_number_at(code_only, m.start())
            _emit(
                _mk(
                    "PQC-SOL-006",
                    path,
                    ln,
                    raw_lines,
                    test_only,
                    primitive_name="WebAuthn-P256",
                    cbom_primitive="signature",
                    usage="signature",
                    exposure_state="onchain-public",
                    crypto_functions=("verify",),
                    curve="P-256",
                    nist_q_level=0,
                    classical_level=128,
                )
            )
    if webauthn_aliases and not defines_webauthn_lib:
        wa_pat = "|".join(re.escape(a) for a in sorted(webauthn_aliases))
        for m in re.finditer(rf"\b(?:{wa_pat})\s*\.\s*verify\s*\(", code_only):
            ln = line_number_at(code_only, m.start())
            _emit(
                _mk(
                    "PQC-SOL-006",
                    path,
                    ln,
                    raw_lines,
                    test_only,
                    primitive_name="WebAuthn-P256",
                    cbom_primitive="signature",
                    usage="signature",
                    exposure_state="onchain-public",
                    crypto_functions=("verify",),
                    curve="P-256",
                    nist_q_level=0,
                    classical_level=128,
                )
            )

    # PQC-SOL-007: Solidity EIP-712 typed-data signing domain (EIP712 / _hashTypedDataV4)
    defines_hash_typed_v4 = bool(re.search(r"\bfunction\s+_hashTypedDataV4\s*\(", code_only))
    if defines_eip712_contract and defines_hash_typed_v4:
        for m in re.finditer(r"\bfunction\s+_hashTypedDataV4\s*\(", code_only):
            ln = line_number_at(code_only, m.start())
            _emit(
                _mk(
                    "PQC-SOL-007",
                    path,
                    ln,
                    raw_lines,
                    test_only,
                    primitive_name="EIP712-ECDSA",
                    cbom_primitive="signature",
                    usage="signature",
                    exposure_state="onchain-public",
                    crypto_functions=("digest", "verify"),
                    curve="secp256k1",
                    nist_q_level=0,
                    classical_level=128,
                )
            )
    else:
        matched_typed_call = False
        if not defines_hash_typed_v4:
            for m in re.finditer(r"(?<![.\w])_hashTypedDataV4\s*\(", code_only):
                matched_typed_call = True
                ln = line_number_at(code_only, m.start())
                _emit(
                    _mk(
                        "PQC-SOL-007",
                        path,
                        ln,
                        raw_lines,
                        test_only,
                        primitive_name="EIP712-ECDSA",
                        cbom_primitive="signature",
                        usage="signature",
                        exposure_state="onchain-public",
                        crypto_functions=("digest", "verify"),
                        curve="secp256k1",
                        nist_q_level=0,
                        classical_level=128,
                    )
                )
        if eip712_aliases and not matched_typed_call:
            eip_pat = "|".join(re.escape(a) for a in sorted(eip712_aliases))
            for m in re.finditer(
                rf"\b(?:abstract\s+)?contract\s+[A-Za-z_$][\w$]*\s+is\s+[^{{;]*\b(?:{eip_pat})\b",
                code_only,
            ):
                ln = line_number_at(code_only, m.start())
                _emit(
                    _mk(
                        "PQC-SOL-007",
                        path,
                        ln,
                        raw_lines,
                        test_only,
                        primitive_name="EIP712-ECDSA",
                        cbom_primitive="signature",
                        usage="signature",
                        exposure_state="onchain-public",
                        crypto_functions=("digest", "verify"),
                        curve="secp256k1",
                        nist_q_level=0,
                        classical_level=128,
                    )
                )

    # PQC-INV-002: builtin keccak256(...) and sha256(...)
    if not re.search(r"\bfunction\s+keccak256\b", code_only):
        for m in re.finditer(r"(?<![.\w])keccak256\s*\(", code_only):
            ln = line_number_at(code_only, m.start())
            _emit(
                _mk(
                    "PQC-INV-002",
                    path,
                    ln,
                    raw_lines,
                    test_only,
                    primitive_name="Keccak-256",
                    cbom_primitive="hash",
                    usage="hash",
                    exposure_class="NONE",
                    threat_model="NONE",
                    crypto_functions=("digest",),
                    parameter_set="256",
                    nist_q_level=2,
                    classical_level=256,
                )
            )
    if not re.search(r"\bfunction\s+sha256\b", code_only):
        for m in re.finditer(r"(?<![.\w])sha256\s*\(", code_only):
            ln = line_number_at(code_only, m.start())
            _emit(
                _mk(
                    "PQC-INV-002",
                    path,
                    ln,
                    raw_lines,
                    test_only,
                    primitive_name="SHA-256",
                    cbom_primitive="hash",
                    usage="hash",
                    exposure_class="NONE",
                    threat_model="NONE",
                    crypto_functions=("digest",),
                    parameter_set="256",
                    nist_q_level=2,
                    classical_level=256,
                )
            )

    return findings, notes


# ---------------------------------------------------------------------------
# Rust / Solana / Cosmos (PQC-RS-001 .. PQC-RS-004, PQC-INV-001/002)
# ---------------------------------------------------------------------------
def scan_rust(path: str, text: str, test_only: bool) -> Tuple[List[Finding], List[CoverageNote]]:
    findings: List[Finding] = []
    notes: List[CoverageNote] = []
    raw_lines = tuple(text.splitlines())
    code_only = strip_c_style(text, strip_strings=True)

    hybrid_present = bool(re.search(r"\b(?:ml_kem|pqcrypto_kyber|pqcrypto_mlkem|oqs|fips203)\b", code_only))
    shadows_secp = bool(re.search(r"\bmod\s+secp256k1\b", code_only))

    # PQC-RS-001: ECDSA / secp256k1 / P-256 / Solana secp256k1_recover / CosmWasm
    rs_ecdsa_patterns = [
        r"\b(?:k256::(?:ecdsa|schnorr)|p256::ecdsa)\b",
        r"\bring::signature::(?:ECDSA_P256_\w+|ECDSA_P384_\w+|EcdsaKeyPair)\b",
        r"\bsolana_program::secp256k1_recover\b",
    ]
    if not shadows_secp:
        rs_ecdsa_patterns.append(r"\bsecp256k1::(?:Secp256k1|sign_ecdsa|verify_ecdsa|recover_ecdsa)\b")
    if re.search(r"\bcosmwasm_std\b", code_only):
        rs_ecdsa_patterns.append(r"\.(?:secp256k1_verify|secp256r1_verify|secp256k1_recover_pubkey)\s*\(")

    for pat in rs_ecdsa_patterns:
        for m in re.finditer(pat, code_only):
            ln = line_number_at(code_only, m.start())
            findings.append(
                _mk(
                    "PQC-RS-001",
                    path,
                    ln,
                    raw_lines,
                    test_only,
                    primitive_name="ECDSA-secp256k1",
                    cbom_primitive="signature",
                    usage="signature",
                    crypto_functions=("sign", "verify"),
                    curve="secp256k1",
                    nist_q_level=0,
                    classical_level=128,
                )
            )

    # PQC-RS-002: Ed25519 (deliberately NOT matching bare curve25519_dalek)
    rs_ed_patterns = [
        r"\bed25519_dalek::(?:SigningKey|VerifyingKey|Keypair|Signer|Verifier|Signature)\b",
        r"\bed25519_compact::\w+",
        r"\bring::signature::(?:ED25519|Ed25519KeyPair)\b",
        r"\bsolana_sdk::signer::keypair::Keypair\b",
        r"\bsolana_program::ed25519_program\b",
    ]
    if re.search(r"\bcosmwasm_std\b", code_only):
        rs_ed_patterns.append(r"\.(?:ed25519_verify|ed25519_batch_verify)\s*\(")

    for pat in rs_ed_patterns:
        for m in re.finditer(pat, code_only):
            ln = line_number_at(code_only, m.start())
            findings.append(
                _mk(
                    "PQC-RS-002",
                    path,
                    ln,
                    raw_lines,
                    test_only,
                    primitive_name="Ed25519",
                    cbom_primitive="signature",
                    usage="signature",
                    crypto_functions=("sign", "verify"),
                    curve="Ed25519",
                    nist_q_level=0,
                    classical_level=128,
                )
            )

    # PQC-RS-003: RSA (KEX-CRIT if Oaep / Pkcs1v15Encrypt, else SIG-HIGH)
    has_rsa_encrypt = bool(re.search(r"\b(?:Oaep|Pkcs1v15Encrypt)\b", code_only))
    for pat in (
        r"\brsa::(?:RsaPrivateKey|RsaPublicKey|Pkcs1v15Sign|Pkcs1v15Encrypt|Oaep|Pss)\b",
        r"\bring::signature::(?:RsaKeyPair|RSA_PKCS1_\w+|RSA_PSS_\w+)\b",
        r"\bopenssl::rsa::Rsa\b",
    ):
        for m in re.finditer(pat, code_only):
            ln = line_number_at(code_only, m.start())
            is_enc = has_rsa_encrypt or ("Encrypt" in m.group(0)) or ("Oaep" in m.group(0))
            findings.append(
                _mk(
                    "PQC-RS-003",
                    path,
                    ln,
                    raw_lines,
                    test_only,
                    primitive_name="RSA-OAEP" if is_enc else "RSA",
                    cbom_primitive="pke" if is_enc else "signature",
                    usage="encryption" if is_enc else "signature",
                    exposure_class="KEX-CRIT" if is_enc else "SIG-HIGH",
                    threat_model="HNDL" if is_enc else "FORGERY_AT_CRQC",
                    crypto_functions=("encrypt", "decrypt") if is_enc else ("sign", "verify"),
                    padding="oaep" if "Oaep" in m.group(0) else None,
                    nist_q_level=0,
                    classical_level=112,
                )
            )

    # PQC-RS-004: ECDH / X25519 (KEX-CRIT, downgraded if hybrid detected)
    for pat in (
        r"\bx25519_dalek::(?:EphemeralSecret|StaticSecret)\b",
        r"\b(?:k256|p256)::ecdh\b",
        r"\bring::agreement::(?:agree_ephemeral|X25519|ECDH_P256|ECDH_P384)\b",
    ):
        for m in re.finditer(pat, code_only):
            ln = line_number_at(code_only, m.start())
            findings.append(
                _mk(
                    "PQC-RS-004",
                    path,
                    ln,
                    raw_lines,
                    test_only,
                    primitive_name="X25519" if "25519" in m.group(0) else "ECDH",
                    cbom_primitive="key-agree",
                    usage="key-establishment",
                    exposure_class="SIG-MED" if hybrid_present else "KEX-CRIT",
                    threat_model="HNDL",
                    crypto_functions=("keyderive",),
                    curve="Curve25519" if "25519" in m.group(0) else None,
                    nist_q_level=0,
                    classical_level=128,
                    hybrid_detected=hybrid_present,
                )
            )

    # Inventory (0 penalty)
    for m in re.finditer(r"\b(?:Aes256Gcm|ChaCha20Poly1305)\b", code_only):
        ln = line_number_at(code_only, m.start())
        findings.append(
            _mk(
                "PQC-INV-001",
                path,
                ln,
                raw_lines,
                test_only,
                primitive_name="AES-256-GCM" if "Aes" in m.group(0) else "ChaCha20-Poly1305",
                cbom_primitive="ae",
                usage="symmetric",
                exposure_class="NONE",
                threat_model="NONE",
                crypto_functions=("encrypt", "decrypt"),
                parameter_set="256",
                mode="gcm" if "Aes" in m.group(0) else None,
                nist_q_level=5,
                classical_level=256,
            )
        )
    for m in re.finditer(r"\b(?:sha2::Sha256|sha3::Keccak256)\b", code_only):
        ln = line_number_at(code_only, m.start())
        is_keccak = "Keccak" in m.group(0)
        findings.append(
            _mk(
                "PQC-INV-002",
                path,
                ln,
                raw_lines,
                test_only,
                primitive_name="Keccak-256" if is_keccak else "SHA-256",
                cbom_primitive="hash",
                usage="hash",
                exposure_class="NONE",
                threat_model="NONE",
                crypto_functions=("digest",),
                parameter_set="256",
                nist_q_level=2,
                classical_level=256,
            )
        )

    return findings, notes


# ---------------------------------------------------------------------------
# JavaScript / TypeScript (PQC-JS-001 .. PQC-JS-004, PQC-INV-001/002)
# ---------------------------------------------------------------------------
def _parse_js_imports(no_comments: str) -> Tuple[Dict[str, str], Dict[str, Tuple[str, str]]]:
    """Return (namespace_aliases: local->pkg, named_imports: local->(pkg, orig))."""
    ns: Dict[str, str] = {}
    named: Dict[str, Tuple[str, str]] = {}

    # import * as foo from 'pkg'  OR  import foo from 'pkg'
    for m in re.finditer(
        r"""import\s+(?:\*\s+as\s+)?(\w+)\s+from\s+['"]([^'"]+)['"]""",
        no_comments,
    ):
        ns[m.group(1)] = m.group(2)

    # import { a, b as c } from 'pkg'
    for m in re.finditer(
        r"""import\s*\{([^}]+)\}\s*from\s+['"]([^'"]+)['"]""",
        no_comments,
    ):
        pkg = m.group(2)
        for item in m.group(1).split(","):
            parts = [p.strip() for p in item.strip().split(" as ")]
            if parts and parts[0]:
                orig = parts[0]
                local = parts[1] if len(parts) > 1 else orig
                named[local] = (pkg, orig)

    # const foo = require('pkg')
    for m in re.finditer(
        r"""(?:const|let|var)\s+(\w+)\s*=\s*require\s*\(\s*['"]([^'"]+)['"]\s*\)""",
        no_comments,
    ):
        ns[m.group(1)] = m.group(2)

    # const { a, b: c } = require('pkg')
    for m in re.finditer(
        r"""(?:const|let|var)\s*\{([^}]+)\}\s*=\s*require\s*\(\s*['"]([^'"]+)['"]\s*\)""",
        no_comments,
    ):
        pkg = m.group(2)
        for item in m.group(1).split(","):
            parts = [p.strip() for p in item.strip().split(":")]
            if parts and parts[0]:
                orig = parts[0]
                local = parts[1] if len(parts) > 1 else orig
                named[local] = (pkg, orig)

    return ns, named


def scan_javascript(path: str, text: str, test_only: bool) -> Tuple[List[Finding], List[CoverageNote]]:
    findings: List[Finding] = []
    notes: List[CoverageNote] = []
    raw_lines = tuple(text.splitlines())
    no_comments = strip_c_style(text, strip_strings=False)
    ns, named = _parse_js_imports(no_comments)

    crypto_ns = {k for k, p in ns.items() if p in ("crypto", "node:crypto")}
    crypto_named = {k: orig for k, (p, orig) in named.items() if p in ("crypto", "node:crypto")}

    # PQC-JS-001 & PQC-JS-002: node:crypto calls
    def _crypto_call_pat(func_names: Tuple[str, ...]) -> List[str]:
        pats: List[str] = []
        if crypto_ns:
            ns_p = "|".join(re.escape(a) for a in sorted(crypto_ns))
            fn_p = "|".join(re.escape(f) for f in func_names)
            pats.append(rf"\b(?:{ns_p})\s*\.\s*({fn_p})\s*\(")
        local_matches = [k for k, orig in crypto_named.items() if orig in func_names]
        if local_matches:
            lm_p = "|".join(re.escape(a) for a in sorted(local_matches))
            pats.append(rf"(?<![.\w])({lm_p})\s*\(")
        return pats

    # generateKeyPair / generateKeyPairSync with literal first arg
    for pat in _crypto_call_pat(("generateKeyPair", "generateKeyPairSync")):
        for m in re.finditer(pat + r"""\s*['"](rsa|rsa-pss|ec|ed25519|ed448|x25519|x448)['"]""", no_comments):
            ln = line_number_at(no_comments, m.start())
            algo = m.group(2)
            if algo in ("rsa", "rsa-pss"):
                findings.append(
                    _mk(
                        "PQC-JS-001",
                        path,
                        ln,
                        raw_lines,
                        test_only,
                        primitive_name="RSA-PSS" if algo == "rsa-pss" else "RSA",
                        cbom_primitive="signature",
                        usage="signature",
                        crypto_functions=("keygen",),
                        nist_q_level=0,
                        classical_level=112,
                    )
                )
            else:
                is_kex = algo in ("x25519", "x448")
                findings.append(
                    _mk(
                        "PQC-JS-002",
                        path,
                        ln,
                        raw_lines,
                        test_only,
                        primitive_name=algo.upper(),
                        cbom_primitive="key-agree" if is_kex else "signature",
                        usage="key-establishment" if is_kex else "signature",
                        exposure_class="KEX-CRIT" if is_kex else "SIG-HIGH",
                        threat_model="HNDL" if is_kex else "FORGERY_AT_CRQC",
                        crypto_functions=("keygen",),
                        curve="Curve25519" if "25519" in algo else None,
                        nist_q_level=0,
                        classical_level=128,
                    )
                )

    # publicEncrypt / privateDecrypt -> PQC-JS-001 KEX-CRIT
    for pat in _crypto_call_pat(("publicEncrypt", "privateDecrypt")):
        for m in re.finditer(pat, no_comments):
            ln = line_number_at(no_comments, m.start())
            findings.append(
                _mk(
                    "PQC-JS-001",
                    path,
                    ln,
                    raw_lines,
                    test_only,
                    primitive_name="RSA-OAEP",
                    cbom_primitive="pke",
                    usage="encryption",
                    exposure_class="KEX-CRIT",
                    threat_model="HNDL",
                    crypto_functions=("encrypt", "decrypt"),
                    nist_q_level=0,
                    classical_level=112,
                )
            )

    # createECDH / diffieHellman -> PQC-JS-002 KEX-CRIT
    for pat in _crypto_call_pat(("createECDH", "diffieHellman")):
        for m in re.finditer(pat, no_comments):
            ln = line_number_at(no_comments, m.start())
            findings.append(
                _mk(
                    "PQC-JS-002",
                    path,
                    ln,
                    raw_lines,
                    test_only,
                    primitive_name="ECDH",
                    cbom_primitive="key-agree",
                    usage="key-establishment",
                    exposure_class="KEX-CRIT",
                    threat_model="HNDL",
                    crypto_functions=("keyderive",),
                    nist_q_level=0,
                    classical_level=128,
                )
            )

    # WebCrypto subtle.* calls with explicit algorithm object literal
    for m in re.finditer(
        r"""\bsubtle\s*\.\s*(?:generateKey|importKey|sign|verify|encrypt|decrypt|deriveKey|deriveBits)\s*\(\s*\{\s*name\s*:\s*['"](RSA-OAEP|RSASSA-PKCS1-v1_5|RSA-PSS|ECDSA|ECDH|Ed25519|X25519)['"]""",
        no_comments,
    ):
        ln = line_number_at(no_comments, m.start())
        alg = m.group(1)
        if alg.startswith("RSA"):
            is_enc = alg == "RSA-OAEP"
            findings.append(
                _mk(
                    "PQC-JS-001",
                    path,
                    ln,
                    raw_lines,
                    test_only,
                    primitive_name=alg,
                    cbom_primitive="pke" if is_enc else "signature",
                    usage="encryption" if is_enc else "signature",
                    exposure_class="KEX-CRIT" if is_enc else "SIG-HIGH",
                    threat_model="HNDL" if is_enc else "FORGERY_AT_CRQC",
                    crypto_functions=("encrypt", "decrypt") if is_enc else ("sign", "verify"),
                    nist_q_level=0,
                    classical_level=112,
                )
            )
        else:
            is_kex = alg in ("ECDH", "X25519")
            findings.append(
                _mk(
                    "PQC-JS-002",
                    path,
                    ln,
                    raw_lines,
                    test_only,
                    primitive_name=alg,
                    cbom_primitive="key-agree" if is_kex else "signature",
                    usage="key-establishment" if is_kex else "signature",
                    exposure_class="KEX-CRIT" if is_kex else "SIG-HIGH",
                    threat_model="HNDL" if is_kex else "FORGERY_AT_CRQC",
                    crypto_functions=("keyderive",) if is_kex else ("sign", "verify"),
                    nist_q_level=0,
                    classical_level=128,
                )
            )

    # PQC-JS-003: ethers / viem
    web3_pkgs = {"ethers", "viem", "viem/accounts", "@ethersproject/wallet", "@ethersproject/signing-key"}
    web3_ns = {k for k, p in ns.items() if p in web3_pkgs}
    web3_funcs = {
        "Wallet",
        "SigningKey",
        "verifyMessage",
        "verifyTypedData",
        "recoverAddress",
        "recoverPublicKey",
        "recoverMessageAddress",
        "privateKeyToAccount",
        "generatePrivateKey",
    }
    web3_named = [k for k, (p, orig) in named.items() if p in web3_pkgs and orig in web3_funcs]
    w3_pats: List[str] = []
    if web3_ns:
        w3_pats.append(rf"\b(?:{'|'.join(re.escape(a) for a in sorted(web3_ns))})\s*\.\s*(?:{'|'.join(sorted(web3_funcs))})\s*\(")
    if web3_named:
        w3_pats.append(rf"(?<![.\w])(?:{'|'.join(re.escape(a) for a in sorted(web3_named))})\s*\(")
    for pat in w3_pats:
        for m in re.finditer(pat, no_comments):
            ln = line_number_at(no_comments, m.start())
            findings.append(
                _mk(
                    "PQC-JS-003",
                    path,
                    ln,
                    raw_lines,
                    test_only,
                    primitive_name="ECDSA-secp256k1",
                    cbom_primitive="signature",
                    usage="signature",
                    crypto_functions=("sign", "verify"),
                    curve="secp256k1",
                    nist_q_level=0,
                    classical_level=128,
                )
            )

    # PQC-JS-004: @noble/secp256k1, @noble/ed25519, @noble/curves/<curve>
    noble_curve_re = re.compile(
        r"^@noble/(?:secp256k1|ed25519|curves/(?:secp256k1|p256|p384|p521|ed25519|ed448|bls12-381))$"
    )
    noble_ns = {k: p for k, p in ns.items() if noble_curve_re.match(p)}
    noble_named = {k: (p, orig) for k, (p, orig) in named.items() if noble_curve_re.match(p)}
    for alias, pkg in noble_ns.items():
        for m in re.finditer(rf"\b{re.escape(alias)}\s*\.\s*(sign|verify|getSharedSecret|getPublicKey)\s*\(", no_comments):
            ln = line_number_at(no_comments, m.start())
            fn = m.group(1)
            is_kex = fn == "getSharedSecret"
            findings.append(
                _mk(
                    "PQC-JS-004",
                    path,
                    ln,
                    raw_lines,
                    test_only,
                    primitive_name="ECDH" if is_kex else ("Ed25519" if "ed25519" in pkg else "ECDSA-secp256k1"),
                    cbom_primitive="key-agree" if is_kex else "signature",
                    usage="key-establishment" if is_kex else "signature",
                    exposure_class="KEX-CRIT" if is_kex else "SIG-HIGH",
                    threat_model="HNDL" if is_kex else "FORGERY_AT_CRQC",
                    crypto_functions=("keyderive",) if is_kex else ("sign", "verify"),
                    nist_q_level=0,
                    classical_level=128,
                )
            )
    for local, (pkg, orig) in noble_named.items():
        if orig in ("sign", "verify", "getSharedSecret", "getPublicKey", "x25519", "x448"):
            for m in re.finditer(rf"(?<![.\w]){re.escape(local)}\s*\(", no_comments):
                ln = line_number_at(no_comments, m.start())
                is_kex = orig in ("getSharedSecret", "x25519", "x448")
                findings.append(
                    _mk(
                        "PQC-JS-004",
                        path,
                        ln,
                        raw_lines,
                        test_only,
                        primitive_name="X25519" if orig == "x25519" else ("ECDH" if is_kex else "ECDSA-secp256k1"),
                        cbom_primitive="key-agree" if is_kex else "signature",
                        usage="key-establishment" if is_kex else "signature",
                        exposure_class="KEX-CRIT" if is_kex else "SIG-HIGH",
                        threat_model="HNDL" if is_kex else "FORGERY_AT_CRQC",
                        crypto_functions=("keyderive",) if is_kex else ("sign", "verify"),
                        nist_q_level=0,
                        classical_level=128,
                    )
                )

    # Inventory (PQC-INV-001, PQC-INV-002)
    for pat in _crypto_call_pat(("createCipheriv", "createDecipheriv")):
        for m in re.finditer(pat + r"""\s*['"](aes-256-gcm|aes-256-cbc|chacha20-poly1305)['"]""", no_comments):
            ln = line_number_at(no_comments, m.start())
            alg = m.group(2)
            findings.append(
                _mk(
                    "PQC-INV-001",
                    path,
                    ln,
                    raw_lines,
                    test_only,
                    primitive_name=alg.upper(),
                    cbom_primitive="block-cipher" if "cbc" in alg else "ae",
                    usage="symmetric",
                    exposure_class="NONE",
                    threat_model="NONE",
                    crypto_functions=("encrypt", "decrypt"),
                    parameter_set="256",
                    mode="cbc" if "cbc" in alg else ("gcm" if "gcm" in alg else None),
                    nist_q_level=5,
                    classical_level=256,
                )
            )
    for pat in _crypto_call_pat(("createHash",)):
        for m in re.finditer(pat + r"""\s*['"](sha256|sha384|sha512)['"]""", no_comments):
            ln = line_number_at(no_comments, m.start())
            findings.append(
                _mk(
                    "PQC-INV-002",
                    path,
                    ln,
                    raw_lines,
                    test_only,
                    primitive_name=m.group(2).upper().replace("SHA", "SHA-"),
                    cbom_primitive="hash",
                    usage="hash",
                    exposure_class="NONE",
                    threat_model="NONE",
                    crypto_functions=("digest",),
                    parameter_set=m.group(2)[3:],
                    nist_q_level=2,
                    classical_level=256,
                )
            )

    return findings, notes


# ---------------------------------------------------------------------------
# Python (real Python AST: PQC-PY-001 .. PQC-PY-004, PQC-INV-001/002)
# ---------------------------------------------------------------------------
def _resolve_attr(node: ast.AST, imports: Dict[str, str]) -> str:
    """Resolve an AST Call func node (Name/Attribute) to a dotted canonical symbol."""
    parts: List[str] = []
    cur = node
    while isinstance(cur, ast.Attribute):
        parts.append(cur.attr)
        cur = cur.value
    if isinstance(cur, ast.Name):
        base = imports.get(cur.id, cur.id)
        parts.append(base)
        parts.reverse()
        return ".".join(parts)
    return ""


def scan_python(path: str, text: str, test_only: bool) -> Tuple[List[Finding], List[CoverageNote]]:
    findings: List[Finding] = []
    notes: List[CoverageNote] = []
    raw_lines = tuple(text.splitlines())

    try:
        tree = ast.parse(text, filename=path)
    except SyntaxError as exc:
        notes.append(CoverageNote(path=path, reason="parse_error", detail=f"Python SyntaxError: {exc.msg}"))
        return findings, notes

    imports: Dict[str, str] = {}
    has_oaep = False
    hybrid_present = False

    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            for alias in node.names:
                local = alias.asname or alias.name.split(".")[0]
                imports[local] = alias.name
                if alias.name.startswith(("oqs", "pqcrypto", "kyber")):
                    hybrid_present = True
        elif isinstance(node, ast.ImportFrom) and node.module:
            if node.module.startswith(("oqs", "pqcrypto", "kyber")):
                hybrid_present = True
            for alias in node.names:
                local = alias.asname or alias.name
                imports[local] = f"{node.module}.{alias.name}"
                if alias.name == "OAEP":
                    has_oaep = True
        elif isinstance(node, ast.Attribute) and node.attr == "OAEP":
            has_oaep = True

    for node in ast.walk(tree):
        if not isinstance(node, ast.Call):
            continue
        fq = _resolve_attr(node.func, imports)
        if not fq:
            continue
        ln = getattr(node, "lineno", 1)

        # PQC-PY-001: cryptography RSA / PyCryptodome RSA
        if fq.startswith(
            (
                "cryptography.hazmat.primitives.asymmetric.rsa.generate_private_key",
                "Crypto.PublicKey.RSA.generate",
                "Cryptodome.PublicKey.RSA.generate",
            )
        ):
            findings.append(
                _mk(
                    "PQC-PY-001",
                    path,
                    ln,
                    raw_lines,
                    test_only,
                    primitive_name="RSA-OAEP" if has_oaep else "RSA",
                    cbom_primitive="pke" if has_oaep else "signature",
                    usage="encryption" if has_oaep else "unknown",
                    exposure_class="KEX-CRIT" if has_oaep else "SIG-HIGH",
                    threat_model="HNDL" if has_oaep else "FORGERY_AT_CRQC",
                    crypto_functions=("keygen",),
                    padding="oaep" if has_oaep else None,
                    nist_q_level=0,
                    classical_level=112,
                )
            )
            continue

        # PQC-PY-002: cryptography.hazmat.primitives.asymmetric.{ec, ed25519, ed448, x25519, x448, dh}
        if fq.startswith("cryptography.hazmat.primitives.asymmetric."):
            sub = fq.split(".")[4] if len(fq.split(".")) > 4 else ""
            if sub in ("x25519", "x448", "dh") or fq.endswith(".ECDH"):
                findings.append(
                    _mk(
                        "PQC-PY-002",
                        path,
                        ln,
                        raw_lines,
                        test_only,
                        primitive_name=sub.upper() if sub else "ECDH",
                        cbom_primitive="key-agree",
                        usage="key-establishment",
                        exposure_class="SIG-MED" if hybrid_present else "KEX-CRIT",
                        threat_model="HNDL",
                        crypto_functions=("keyderive",),
                        nist_q_level=0,
                        classical_level=128,
                        hybrid_detected=hybrid_present,
                    )
                )
                continue
            if sub in ("ec", "ed25519", "ed448") and any(
                k in fq for k in ("generate_private_key", "generate", "ECDSA")
            ):
                findings.append(
                    _mk(
                        "PQC-PY-002",
                        path,
                        ln,
                        raw_lines,
                        test_only,
                        primitive_name="Ed25519" if sub == "ed25519" else ("Ed448" if sub == "ed448" else "ECDSA"),
                        cbom_primitive="signature",
                        usage="signature",
                        crypto_functions=("keygen", "sign"),
                        curve="Ed25519" if sub == "ed25519" else None,
                        nist_q_level=0,
                        classical_level=128,
                    )
                )
                continue

        # PQC-PY-003: eth_account / eth_keys
        if fq.startswith(("eth_account.Account.", "eth_keys.keys.")) and any(
            fq.endswith(m)
            for m in (
                ".sign_message",
                ".recover_message",
                ".from_key",
                ".create",
                ".sign_transaction",
                ".sign_typed_data",
                ".PrivateKey",
                ".ecdsa_sign",
                ".recover_public_key_from_msg_hash",
            )
        ):
            findings.append(
                _mk(
                    "PQC-PY-003",
                    path,
                    ln,
                    raw_lines,
                    test_only,
                    primitive_name="ECDSA-secp256k1",
                    cbom_primitive="signature",
                    usage="signature",
                    crypto_functions=("sign", "verify"),
                    curve="secp256k1",
                    nist_q_level=0,
                    classical_level=128,
                )
            )
            continue

        # PQC-PY-004: ecdsa package
        if fq.startswith(("ecdsa.SigningKey.", "ecdsa.VerifyingKey.")):
            findings.append(
                _mk(
                    "PQC-PY-004",
                    path,
                    ln,
                    raw_lines,
                    test_only,
                    primitive_name="ECDSA",
                    cbom_primitive="signature",
                    usage="signature",
                    crypto_functions=("sign", "verify"),
                    nist_q_level=0,
                    classical_level=128,
                )
            )
            continue

        # Inventory: hashlib.sha256 / sha384 / sha512 & AESGCM
        if fq in ("hashlib.sha256", "hashlib.sha384", "hashlib.sha512"):
            bits = fq.split("sha")[-1]
            findings.append(
                _mk(
                    "PQC-INV-002",
                    path,
                    ln,
                    raw_lines,
                    test_only,
                    primitive_name=f"SHA-{bits}",
                    cbom_primitive="hash",
                    usage="hash",
                    exposure_class="NONE",
                    threat_model="NONE",
                    crypto_functions=("digest",),
                    parameter_set=bits,
                    nist_q_level=2,
                    classical_level=int(bits),
                )
            )
        elif fq in (
            "cryptography.hazmat.primitives.ciphers.aead.AESGCM",
            "cryptography.hazmat.primitives.ciphers.aead.ChaCha20Poly1305",
        ):
            is_aes = fq.endswith("AESGCM")
            findings.append(
                _mk(
                    "PQC-INV-001",
                    path,
                    ln,
                    raw_lines,
                    test_only,
                    primitive_name="AES-256-GCM" if is_aes else "ChaCha20-Poly1305",
                    cbom_primitive="ae",
                    usage="symmetric",
                    exposure_class="NONE",
                    threat_model="NONE",
                    crypto_functions=("encrypt", "decrypt"),
                    parameter_set="256",
                    mode="gcm" if is_aes else None,
                    nist_q_level=5,
                    classical_level=256,
                )
            )

    return findings, notes


# ---------------------------------------------------------------------------
# Go (PQC-GO-001 .. PQC-GO-004, PQC-INV-001/002)
# ---------------------------------------------------------------------------
def _parse_go_imports(no_comments: str) -> Dict[str, str]:
    """Return alias -> full import path (excluding blank `_` imports)."""
    imports: Dict[str, str] = {}
    # Single-line import
    for m in re.finditer(r'import\s+(?:(\w+|\.|_)\s+)?"([^"]+)"', no_comments):
        alias, imp_path = m.group(1), m.group(2)
        if alias == "_":
            continue
        local = alias if alias and alias != "." else imp_path.rstrip("/").split("/")[-1]
        imports[local] = imp_path

    # Block imports: import ( ... )
    for block in re.finditer(r"import\s*\((.*?)\)", no_comments, re.DOTALL):
        for m in re.finditer(r'(?:(\w+|\.|_)\s+)?"([^"]+)"', block.group(1)):
            alias, imp_path = m.group(1), m.group(2)
            if alias == "_":
                continue
            local = alias if alias and alias != "." else imp_path.rstrip("/").split("/")[-1]
            imports[local] = imp_path

    return imports


def scan_go(path: str, text: str, test_only: bool) -> Tuple[List[Finding], List[CoverageNote]]:
    findings: List[Finding] = []
    notes: List[CoverageNote] = []
    raw_lines = tuple(text.splitlines())
    no_comments = strip_c_style(text, strip_strings=False)
    code_only = strip_c_style(text, strip_strings=True)

    imports = _parse_go_imports(no_comments)
    hybrid_present = ("crypto/mlkem" in imports.values()) or ("X25519MLKEM768" in code_only)

    for alias, imp_path in sorted(imports.items()):
        # PQC-GO-001: crypto/rsa
        if imp_path == "crypto/rsa":
            for m in re.finditer(
                rf"\b{re.escape(alias)}\s*\.\s*(GenerateKey|EncryptOAEP|EncryptPKCS1v15|DecryptOAEP|SignPKCS1v15|SignPSS|VerifyPKCS1v15|VerifyPSS)\s*\(",
                code_only,
            ):
                ln = line_number_at(code_only, m.start())
                fn = m.group(1)
                is_enc = fn.startswith(("Encrypt", "Decrypt"))
                findings.append(
                    _mk(
                        "PQC-GO-001",
                        path,
                        ln,
                        raw_lines,
                        test_only,
                        primitive_name="RSA-OAEP" if "OAEP" in fn else "RSA",
                        cbom_primitive="pke" if is_enc else "signature",
                        usage="encryption" if is_enc else "signature",
                        exposure_class="KEX-CRIT" if is_enc else "SIG-HIGH",
                        threat_model="HNDL" if is_enc else "FORGERY_AT_CRQC",
                        crypto_functions=("encrypt", "decrypt") if is_enc else ("sign", "verify"),
                        padding="oaep" if "OAEP" in fn else None,
                        nist_q_level=0,
                        classical_level=112,
                    )
                )

        # PQC-GO-002: crypto/ecdsa, crypto/elliptic, crypto/ecdh
        elif imp_path in ("crypto/ecdsa", "crypto/elliptic", "crypto/ecdh"):
            is_kex = imp_path == "crypto/ecdh"
            pat = (
                rf"\b{re.escape(alias)}\s*\.\s*(P256|P384|P521|X25519)\s*\("
                if is_kex
                else rf"\b{re.escape(alias)}\s*\.\s*(GenerateKey|Sign|SignASN1|Verify|VerifyASN1|P224|P256|P384|P521)\s*\("
            )
            for m in re.finditer(pat, code_only):
                ln = line_number_at(code_only, m.start())
                findings.append(
                    _mk(
                        "PQC-GO-002",
                        path,
                        ln,
                        raw_lines,
                        test_only,
                        primitive_name="X25519" if m.group(1) == "X25519" else ("ECDH" if is_kex else "ECDSA"),
                        cbom_primitive="key-agree" if is_kex else "signature",
                        usage="key-establishment" if is_kex else "signature",
                        exposure_class=("SIG-MED" if hybrid_present else "KEX-CRIT") if is_kex else "SIG-HIGH",
                        threat_model="HNDL" if is_kex else "FORGERY_AT_CRQC",
                        crypto_functions=("keyderive",) if is_kex else ("sign", "verify"),
                        nist_q_level=0,
                        classical_level=128,
                        hybrid_detected=hybrid_present if is_kex else False,
                    )
                )

        # PQC-GO-003: crypto/ed25519 & x/crypto/curve25519
        elif imp_path in ("crypto/ed25519", "golang.org/x/crypto/ed25519", "golang.org/x/crypto/curve25519"):
            is_kex = imp_path.endswith("curve25519")
            pat = (
                rf"\b{re.escape(alias)}\s*\.\s*(X25519)\s*\("
                if is_kex
                else rf"\b{re.escape(alias)}\s*\.\s*(GenerateKey|Sign|Verify)\s*\("
            )
            for m in re.finditer(pat, code_only):
                ln = line_number_at(code_only, m.start())
                findings.append(
                    _mk(
                        "PQC-GO-003",
                        path,
                        ln,
                        raw_lines,
                        test_only,
                        primitive_name="X25519" if is_kex else "Ed25519",
                        cbom_primitive="key-agree" if is_kex else "signature",
                        usage="key-establishment" if is_kex else "signature",
                        exposure_class=("SIG-MED" if hybrid_present else "KEX-CRIT") if is_kex else "SIG-HIGH",
                        threat_model="HNDL" if is_kex else "FORGERY_AT_CRQC",
                        crypto_functions=("keyderive",) if is_kex else ("sign", "verify"),
                        curve="Curve25519" if is_kex else "Ed25519",
                        nist_q_level=0,
                        classical_level=128,
                        hybrid_detected=hybrid_present if is_kex else False,
                    )
                )

        # PQC-GO-004: go-ethereum/crypto (+ /secp256k1, /ecies)
        elif imp_path in (
            "github.com/ethereum/go-ethereum/crypto",
            "github.com/ethereum/go-ethereum/crypto/secp256k1",
            "github.com/ethereum/go-ethereum/crypto/ecies",
        ):
            is_ecies = imp_path.endswith("/ecies")
            pat = (
                rf"\b{re.escape(alias)}\s*\.\s*(Encrypt|Decrypt|GenerateKey)\s*\("
                if is_ecies
                else rf"\b{re.escape(alias)}\s*\.\s*(Sign|SigToPub|Ecrecover|VerifySignature|GenerateKey|HexToECDSA|S256)\s*\("
            )
            for m in re.finditer(pat, code_only):
                ln = line_number_at(code_only, m.start())
                findings.append(
                    _mk(
                        "PQC-GO-004",
                        path,
                        ln,
                        raw_lines,
                        test_only,
                        primitive_name="ECIES-secp256k1" if is_ecies else "ECDSA-secp256k1",
                        cbom_primitive="pke" if is_ecies else "signature",
                        usage="encryption" if is_ecies else "signature",
                        exposure_class="KEX-CRIT" if is_ecies else "SIG-HIGH",
                        threat_model="HNDL" if is_ecies else "FORGERY_AT_CRQC",
                        crypto_functions=("encrypt", "decrypt") if is_ecies else ("sign", "verify"),
                        curve="secp256k1",
                        nist_q_level=0,
                        classical_level=128,
                    )
                )
            # Inventory Keccak256 separately (0 penalty)
            if not is_ecies:
                for m in re.finditer(rf"\b{re.escape(alias)}\s*\.\s*Keccak256\w*\s*\(", code_only):
                    ln = line_number_at(code_only, m.start())
                    findings.append(
                        _mk(
                            "PQC-INV-002",
                            path,
                            ln,
                            raw_lines,
                            test_only,
                            primitive_name="Keccak-256",
                            cbom_primitive="hash",
                            usage="hash",
                            exposure_class="NONE",
                            threat_model="NONE",
                            crypto_functions=("digest",),
                            parameter_set="256",
                            nist_q_level=2,
                            classical_level=256,
                        )
                    )

        # Inventory: crypto/sha256
        elif imp_path == "crypto/sha256":
            for m in re.finditer(rf"\b{re.escape(alias)}\s*\.\s*(?:Sum256|New)\s*\(", code_only):
                ln = line_number_at(code_only, m.start())
                findings.append(
                    _mk(
                        "PQC-INV-002",
                        path,
                        ln,
                        raw_lines,
                        test_only,
                        primitive_name="SHA-256",
                        cbom_primitive="hash",
                        usage="hash",
                        exposure_class="NONE",
                        threat_model="NONE",
                        crypto_functions=("digest",),
                        parameter_set="256",
                        nist_q_level=2,
                        classical_level=256,
                    )
                )

    return findings, notes


def scan_code_file(path: str, language: str, text: str, test_only: bool) -> Tuple[List[Finding], List[CoverageNote]]:
    """Dispatch code file to the appropriate high-confidence detector."""
    if language == "solidity":
        return scan_solidity(path, text, test_only)
    if language == "rust":
        return scan_rust(path, text, test_only)
    if language == "javascript":
        return scan_javascript(path, text, test_only)
    if language == "python":
        return scan_python(path, text, test_only)
    if language == "go":
        return scan_go(path, text, test_only)
    return [], [CoverageNote(path=path, reason="unsupported_language", detail=language)]
