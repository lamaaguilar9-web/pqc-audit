"""Rule metadata catalog for pqc-audit v0.2.0 (29 high-confidence rules)."""

from __future__ import annotations

from dataclasses import dataclass
from typing import Dict


@dataclass(frozen=True)
class RuleSpec:
    rule_id: str
    name: str
    language: str
    default_exposure_class: str
    default_threat_model: str
    nist_mapping: str
    short_description: str
    recommendation: str


RULES: Dict[str, RuleSpec] = {
    # Solidity
    "PQC-SOL-001": RuleSpec(
        rule_id="PQC-SOL-001",
        name="SolidityBuiltinEcrecover",
        language="solidity",
        default_exposure_class="SIG-HIGH",
        default_threat_model="FORGERY_AT_CRQC",
        nist_mapping="FIPS 204 (ML-DSA) / FIPS 205 (SLH-DSA) via ERC-4337 or ERC-1271",
        short_description="Solidity builtin ecrecover() relies on secp256k1 ECDSA.",
        recommendation=(
            "Plan protocol-level crypto-agility (ERC-4337 / ERC-1271 verifier) for FIPS 204 "
            "(ML-DSA) or FIPS 205 (SLH-DSA); on-chain ecrecover cannot be swapped as a local library drop-in."
        ),
    ),
    "PQC-SOL-002": RuleSpec(
        rule_id="PQC-SOL-002",
        name="SolidityOpenZeppelinECDSA",
        language="solidity",
        default_exposure_class="SIG-HIGH",
        default_threat_model="FORGERY_AT_CRQC",
        nist_mapping="FIPS 204 (ML-DSA) / FIPS 205 (SLH-DSA) via ERC-4337 or ERC-1271",
        short_description="OpenZeppelin/Solady ECDSA.recover/tryRecover/recoverCalldata/tryRecoverCalldata relies on secp256k1.",
        recommendation=(
            "Introduce an ERC-1271 / ERC-7913 abstraction to support post-quantum "
            "contract-wallet verifiers (FIPS 204 / FIPS 205)."
        ),
    ),
    "PQC-SOL-003": RuleSpec(
        rule_id="PQC-SOL-003",
        name="SoliditySignatureChecker",
        language="solidity",
        default_exposure_class="SIG-MED",
        default_threat_model="FORGERY_AT_CRQC",
        nist_mapping="FIPS 204 (ML-DSA) via ERC-1271 / ERC-7913 contract wallet",
        short_description="SignatureChecker supports ERC-1271/ERC-7913 (crypto-agile) but falls back to ECDSA for EOAs.",
        recommendation=(
            "Conditional exposure: keep ERC-1271/ERC-7913 support and plan EOA migration path toward "
            "post-quantum smart accounts as chain/wallet standards mature."
        ),
    ),
    "PQC-SOL-004": RuleSpec(
        rule_id="PQC-SOL-004",
        name="SolidityP256",
        language="solidity",
        default_exposure_class="SIG-HIGH",
        default_threat_model="FORGERY_AT_CRQC",
        nist_mapping="FIPS 204 (ML-DSA) / FIPS 205 (SLH-DSA) via ERC-1271 or ERC-7913",
        short_description="Solidity secp256r1 / P-256 / RIP-7212 (0x100) signature verification or recovery.",
        recommendation=(
            "NIST P-256 (secp256r1) is Shor-vulnerable; decouple signer verification via ERC-1271 / ERC-7913 "
            "to allow migration to FIPS 204 (ML-DSA) or FIPS 205 (SLH-DSA) verifiers."
        ),
    ),
    "PQC-SOL-005": RuleSpec(
        rule_id="PQC-SOL-005",
        name="SolidityRSA",
        language="solidity",
        default_exposure_class="SIG-HIGH",
        default_threat_model="FORGERY_AT_CRQC",
        nist_mapping="FIPS 204 (ML-DSA) / FIPS 205 (SLH-DSA) via ERC-1271 or ERC-7913",
        short_description="Solidity RSA (PKCS#1 v1.5 / RFC 8017) on-chain signature verification.",
        recommendation=(
            "RSA signatures are Shor-vulnerable regardless of modulus size; abstract verification behind "
            "ERC-1271 / ERC-7913 and plan migration to FIPS 204 (ML-DSA) or FIPS 205 (SLH-DSA)."
        ),
    ),
    "PQC-SOL-006": RuleSpec(
        rule_id="PQC-SOL-006",
        name="SolidityWebAuthn",
        language="solidity",
        default_exposure_class="SIG-HIGH",
        default_threat_model="FORGERY_AT_CRQC",
        nist_mapping="FIPS 204 (ML-DSA) / PQ WebAuthn COSE verifier via ERC-1271 or ERC-7913",
        short_description="Solidity WebAuthn assertion verification backed by classical P-256 (ES256) passkeys.",
        recommendation=(
            "On-chain WebAuthn currently verifies ES256 (secp256r1); retain modular ERC-1271 / ERC-7913 "
            "account verifiers to adopt post-quantum WebAuthn (ML-DSA COSE algorithms) as authenticators mature."
        ),
    ),
    "PQC-SOL-007": RuleSpec(
        rule_id="PQC-SOL-007",
        name="SolidityEIP712",
        language="solidity",
        default_exposure_class="SIG-HIGH",
        default_threat_model="FORGERY_AT_CRQC",
        nist_mapping="FIPS 204 (ML-DSA) / FIPS 205 (SLH-DSA) with ERC-1271 / ERC-7913 typed-data verifiers",
        short_description="Solidity EIP-712 typed-data signing domain (_hashTypedDataV4) coupled to classical signatures.",
        recommendation=(
            "Ensure EIP-712 typed-data authorization endpoints accept ERC-1271 / ERC-7913 contract/key "
            "signatures rather than hardcoding EOA secp256k1 recovery."
        ),
    ),
    # Rust / Solana / Cosmos
    "PQC-RS-001": RuleSpec(
        rule_id="PQC-RS-001",
        name="RustECDSA",
        language="rust",
        default_exposure_class="SIG-HIGH",
        default_threat_model="FORGERY_AT_CRQC",
        nist_mapping="FIPS 204 (ML-DSA) / FIPS 205 (SLH-DSA)",
        short_description="Rust ECDSA/secp256k1/P-256 signature usage (k256, p256, secp256k1, ring, Solana/CosmWasm).",
        recommendation=(
            "Abstract signature verification behind a crypto-agile trait and plan migration to "
            "FIPS 204 (ML-DSA) or FIPS 205 (SLH-DSA) where protocol compatibility permits."
        ),
    ),
    "PQC-RS-002": RuleSpec(
        rule_id="PQC-RS-002",
        name="RustEdDSA",
        language="rust",
        default_exposure_class="SIG-HIGH",
        default_threat_model="FORGERY_AT_CRQC",
        nist_mapping="FIPS 204 (ML-DSA) / FIPS 205 (SLH-DSA)",
        short_description="Rust Ed25519 signature usage (ed25519_dalek, ring, solana_sdk, CosmWasm).",
        recommendation=(
            "Isolate Ed25519 signing/verification behind an algorithm-agile interface; track "
            "ecosystem FIPS 204 (ML-DSA) / FIPS 205 (SLH-DSA) migration roadmaps."
        ),
    ),
    "PQC-RS-003": RuleSpec(
        rule_id="PQC-RS-003",
        name="RustRSA",
        language="rust",
        default_exposure_class="SIG-HIGH",
        default_threat_model="FORGERY_AT_CRQC",
        nist_mapping="FIPS 203 (ML-KEM) for encryption; FIPS 204/205 for signatures",
        short_description="Rust RSA key/signing/encryption usage (Shor-vulnerable regardless of key size).",
        recommendation=(
            "Replace RSA key transport/encryption urgently (HNDL risk) with FIPS 203 (ML-KEM) "
            "hybrid schemes; migrate RSA signatures to FIPS 204 (ML-DSA) or FIPS 205 (SLH-DSA)."
        ),
    ),
    "PQC-RS-004": RuleSpec(
        rule_id="PQC-RS-004",
        name="RustECDH",
        language="rust",
        default_exposure_class="KEX-CRIT",
        default_threat_model="HNDL",
        nist_mapping="FIPS 203 (ML-KEM) / X25519MLKEM768",
        short_description="Rust classical ECDH / X25519 key agreement (Harvest-Now-Decrypt-Later risk).",
        recommendation=(
            "Prioritize migrating classical key exchange to a hybrid FIPS 203 (ML-KEM) + X25519 "
            "construction to mitigate Harvest-Now-Decrypt-Later (HNDL) interception."
        ),
    ),
    # TypeScript / JavaScript
    "PQC-JS-001": RuleSpec(
        rule_id="PQC-JS-001",
        name="JSRSA",
        language="javascript",
        default_exposure_class="SIG-HIGH",
        default_threat_model="FORGERY_AT_CRQC",
        nist_mapping="FIPS 203 (ML-KEM) for encryption; FIPS 204/205 for signatures",
        short_description="Node.js crypto or WebCrypto RSA keygen, signing, or encryption.",
        recommendation=(
            "Migrate RSA encryption/key-wrapping urgently (HNDL) to FIPS 203 (ML-KEM) hybrids, "
            "and plan RSA signature migration to FIPS 204 (ML-DSA) or FIPS 205 (SLH-DSA)."
        ),
    ),
    "PQC-JS-002": RuleSpec(
        rule_id="PQC-JS-002",
        name="JSECEdDSAECDH",
        language="javascript",
        default_exposure_class="SIG-HIGH",
        default_threat_model="FORGERY_AT_CRQC",
        nist_mapping="FIPS 204/205 (signatures) or FIPS 203 / X25519MLKEM768 (ECDH/X25519)",
        short_description="Node.js crypto or WebCrypto ECDSA, Ed25519, or ECDH/X25519 usage.",
        recommendation=(
            "Prioritize replacing ECDH/X25519 key agreement with FIPS 203 (ML-KEM) hybrids; "
            "abstract ECDSA/Ed25519 signatures for FIPS 204 (ML-DSA) migration."
        ),
    ),
    "PQC-JS-003": RuleSpec(
        rule_id="PQC-JS-003",
        name="JSWeb3EthersViem",
        language="javascript",
        default_exposure_class="SIG-HIGH",
        default_threat_model="FORGERY_AT_CRQC",
        nist_mapping="FIPS 204 (ML-DSA) / FIPS 205 (SLH-DSA) via protocol/wallet upgrade",
        short_description="ethers/viem secp256k1 signing or signature verification.",
        recommendation=(
            "Track wallet and chain-level account abstraction (ERC-4337/ERC-1271) for post-quantum "
            "signatures; client-side library swaps alone cannot upgrade Ethereum EOA signing."
        ),
    ),
    "PQC-JS-004": RuleSpec(
        rule_id="PQC-JS-004",
        name="JSNobleCurves",
        language="javascript",
        default_exposure_class="SIG-HIGH",
        default_threat_model="FORGERY_AT_CRQC",
        nist_mapping="FIPS 204/205 (signatures) or FIPS 203 (ECDH/x25519)",
        short_description="@noble/secp256k1, @noble/ed25519, or @noble/curves classical elliptic-curve use.",
        recommendation=(
            "Migrate @noble key agreement (`getSharedSecret`/`x25519`) to FIPS 203 hybrids first; "
            "isolate signing calls for FIPS 204 (ML-DSA) adoption."
        ),
    ),
    # Python
    "PQC-PY-001": RuleSpec(
        rule_id="PQC-PY-001",
        name="PythonRSA",
        language="python",
        default_exposure_class="SIG-HIGH",
        default_threat_model="FORGERY_AT_CRQC",
        nist_mapping="FIPS 203 (ML-KEM) for OAEP/encryption; FIPS 204/205 for signatures",
        short_description="Python cryptography/PyCryptodome RSA usage.",
        recommendation=(
            "Replace RSA-OAEP key transport urgently (HNDL) with FIPS 203 (ML-KEM) hybrids; "
            "migrate RSA signatures to FIPS 204 (ML-DSA) or FIPS 205 (SLH-DSA)."
        ),
    ),
    "PQC-PY-002": RuleSpec(
        rule_id="PQC-PY-002",
        name="PythonAsymmetricECC",
        language="python",
        default_exposure_class="SIG-HIGH",
        default_threat_model="FORGERY_AT_CRQC",
        nist_mapping="FIPS 204/205 (ECDSA/EdDSA) or FIPS 203 (ECDH/X25519/DH)",
        short_description="Python cryptography.hazmat EC, Ed25519/Ed448, X25519/X448, or DH usage.",
        recommendation=(
            "Migrate DH/ECDH/X25519 key exchange to FIPS 203 (ML-KEM) hybrids; prepare "
            "ECDSA/Ed25519 signing paths for FIPS 204 (ML-DSA)."
        ),
    ),
    "PQC-PY-003": RuleSpec(
        rule_id="PQC-PY-003",
        name="PythonEthAccount",
        language="python",
        default_exposure_class="SIG-HIGH",
        default_threat_model="FORGERY_AT_CRQC",
        nist_mapping="FIPS 204 (ML-DSA) / FIPS 205 (SLH-DSA) via chain/wallet migration",
        short_description="Python eth_account / eth_keys secp256k1 signing or recovery.",
        recommendation=(
            "Document Ethereum key exposure and track smart-account / protocol-level PQC migration "
            "paths rather than assuming a local drop-in swap."
        ),
    ),
    "PQC-PY-004": RuleSpec(
        rule_id="PQC-PY-004",
        name="PythonEcdsaPackage",
        language="python",
        default_exposure_class="SIG-HIGH",
        default_threat_model="FORGERY_AT_CRQC",
        nist_mapping="FIPS 204 (ML-DSA) / FIPS 205 (SLH-DSA)",
        short_description="Python ecdsa package SigningKey/VerifyingKey usage.",
        recommendation=(
            "Replace classical ECDSA signing with a crypto-agile wrapper targeting FIPS 204 "
            "(ML-DSA) or FIPS 205 (SLH-DSA)."
        ),
    ),
    # Go
    "PQC-GO-001": RuleSpec(
        rule_id="PQC-GO-001",
        name="GoRSA",
        language="go",
        default_exposure_class="SIG-HIGH",
        default_threat_model="FORGERY_AT_CRQC",
        nist_mapping="FIPS 203 (ML-KEM) for OAEP/encryption; FIPS 204/205 for signatures",
        short_description="Go crypto/rsa key generation, signing, or encryption.",
        recommendation=(
            "Migrate RSA encryption urgently (HNDL) to FIPS 203 (`crypto/mlkem` in Go 1.24+); "
            "plan RSA signature migration to FIPS 204 (ML-DSA) or FIPS 205 (SLH-DSA)."
        ),
    ),
    "PQC-GO-002": RuleSpec(
        rule_id="PQC-GO-002",
        name="GoECDSAAndECDH",
        language="go",
        default_exposure_class="SIG-HIGH",
        default_threat_model="FORGERY_AT_CRQC",
        nist_mapping="FIPS 204/205 (ECDSA) or FIPS 203 / X25519MLKEM768 (ECDH)",
        short_description="Go crypto/ecdsa, crypto/elliptic, or crypto/ecdh usage.",
        recommendation=(
            "Enable Go's native `crypto/mlkem` / `tls.X25519MLKEM768` for key exchange; "
            "prepare ECDSA paths for FIPS 204 (ML-DSA)."
        ),
    ),
    "PQC-GO-003": RuleSpec(
        rule_id="PQC-GO-003",
        name="GoEd25519AndCurve25519",
        language="go",
        default_exposure_class="SIG-HIGH",
        default_threat_model="FORGERY_AT_CRQC",
        nist_mapping="FIPS 204/205 (Ed25519) or FIPS 203 (curve25519 X25519)",
        short_description="Go crypto/ed25519 or x/crypto/curve25519 usage.",
        recommendation=(
            "Upgrade X25519 key agreement to hybrid ML-KEM (`crypto/mlkem`); plan Ed25519 "
            "migration to FIPS 204 (ML-DSA) or FIPS 205 (SLH-DSA)."
        ),
    ),
    "PQC-GO-004": RuleSpec(
        rule_id="PQC-GO-004",
        name="GoEthereumCrypto",
        language="go",
        default_exposure_class="SIG-HIGH",
        default_threat_model="FORGERY_AT_CRQC",
        nist_mapping="FIPS 204/205 (signatures) or FIPS 203 (ecies)",
        short_description="go-ethereum/crypto secp256k1 signing, Ecrecover, or ECIES encryption.",
        recommendation=(
            "Prioritize replacing ECIES encryption (HNDL) with FIPS 203 hybrid KEM; track "
            "Ethereum protocol upgrades for secp256k1 signature migration."
        ),
    ),
    # Infra / TLS configs
    "PQC-INF-001": RuleSpec(
        rule_id="PQC-INF-001",
        name="NginxTLSConfig",
        language="nginx",
        default_exposure_class="CFG-HIGH",
        default_threat_model="HNDL",
        nist_mapping="X25519MLKEM768 / FIPS 203 (TLS 1.3 hybrid)",
        short_description="Nginx TLS configuration pins classical-only ECDH curves or disables TLS 1.3.",
        recommendation=(
            "Enable TLSv1.3 and configure `ssl_ecdh_curve X25519MLKEM768:X25519:prime256v1;` "
            "on OpenSSL 3.5+ / BoringSSL, then verify live endpoint negotiation."
        ),
    ),
    "PQC-INF-002": RuleSpec(
        rule_id="PQC-INF-002",
        name="OpenSSLConfig",
        language="openssl",
        default_exposure_class="CFG-HIGH",
        default_threat_model="HNDL",
        nist_mapping="X25519MLKEM768 / FIPS 203",
        short_description="OpenSSL configuration pins classical-only Groups/Curves or MinProtocol < TLSv1.3.",
        recommendation=(
            "Update OpenSSL `Groups` to include `X25519MLKEM768` (OpenSSL 3.5+) and allow TLSv1.3."
        ),
    ),
    "PQC-INF-003": RuleSpec(
        rule_id="PQC-INF-003",
        name="EnvoyTLSConfig",
        language="envoy",
        default_exposure_class="CFG-HIGH",
        default_threat_model="HNDL",
        nist_mapping="X25519MLKEM768 / FIPS 203",
        short_description="Envoy common_tls_context.tls_params.ecdh_curves pins classical-only curves.",
        recommendation=(
            "Include `X25519MLKEM768` in Envoy `ecdh_curves` (verify bundled BoringSSL version supports it)."
        ),
    ),
    "PQC-INF-004": RuleSpec(
        rule_id="PQC-INF-004",
        name="TerraformTLSPolicy",
        language="terraform",
        default_exposure_class="CFG-HIGH",
        default_threat_model="HNDL",
        nist_mapping="X25519MLKEM768 / FIPS 203",
        short_description="Terraform TLS policy pins a classical-only policy or disables TLS 1.3.",
        recommendation=(
            "Upgrade to a provider TLS policy that supports TLS 1.3 hybrid PQ key exchange "
            "(e.g., AWS ELBSecurityPolicy-TLS13-1-2-PQ-* or Cloudflare TLS 1.3 enabled)."
        ),
    ),
    # Low-risk inventory (0 penalty, CBOM only)
    "PQC-INV-001": RuleSpec(
        rule_id="PQC-INV-001",
        name="SymmetricAEADInventory",
        language="inventory",
        default_exposure_class="NONE",
        default_threat_model="NONE",
        nist_mapping="Grover-resistant symmetric primitive (no PQC migration required)",
        short_description="Symmetric encryption (AES-256 / ChaCha20-Poly1305) inventoried in CBOM.",
        recommendation="Retain in CBOM inventory; 256-bit symmetric ciphers are not broken by Shor's algorithm.",
    ),
    "PQC-INV-002": RuleSpec(
        rule_id="PQC-INV-002",
        name="CryptographicHashInventory",
        language="inventory",
        default_exposure_class="NONE",
        default_threat_model="NONE",
        nist_mapping="FIPS 180-4 / FIPS 202 (Grover-resistant hash, no PQC migration required)",
        short_description="Cryptographic hash (SHA-256/384/512, Keccak-256) inventoried in CBOM.",
        recommendation="Retain in CBOM inventory; 256-bit+ hashes are not broken by Shor's algorithm.",
    ),
}
