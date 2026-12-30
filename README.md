# pqc-audit

**Deterministic, 100% offline Post-Quantum Cryptography (PQC) readiness scanner and GitHub Action for Web3 and backend repositories.**

- **License:** MIT (100% open-source, zero telemetry, zero LLM calls in CI)
- **Artifacts emitted:**
  1. **CycloneDX 1.6 CBOM** (`cbom.json`) — deduplicated `cryptographic-asset` components, deterministic `uuid5` `serialNumber`, exact `path:line` occurrences.
  2. **SARIF 2.1.0** (`results.sarif`) — native GitHub Code Scanning integration for actionable production findings only.
  3. **Deterministic PR Comment** (`pr-comment.md`) — single updated comment with threat-model breakdown (`HNDL` vs `FORGERY_AT_CRQC`), A–F score, and explicit coverage limitations.

---

## Why `pqc-audit`?

Most static PQC scanners collapse every crypto hit into one bucket or flag SHA-256 / AES-256 as "quantum-vulnerable". `pqc-audit` separates **threat models** and **negative evidence**:

| Exposure Class | Threat Model | Weight (Cap) | Meaning |
|---|---|---:|---|
| `KEX-CRIT` | **HNDL** (Harvest Now, Decrypt Later) | 10 (cap 40) | Classical key exchange (`ECDH`, `X25519`) or public-key encryption (`RSA-OAEP`, `ECIES`). Urgent today. |
| `CFG-HIGH` | **HNDL** (TLS Config) | 8 (cap 32) | Nginx, OpenSSL, Envoy, or Terraform config pinning classical-only curves or disabling TLS 1.3. |
| `SIG-HIGH` | **FORGERY_AT_CRQC** | 6 (cap 30) | Shor-breakable signatures (`secp256k1`, `Ed25519`, `ECDSA`, `RSA`). Requires protocol/key lifecycle planning. |
| `SIG-MED` | **FORGERY_AT_CRQC** | 3 (cap 12) | Crypto-agile wrappers (e.g., `SignatureChecker` ERC-1271) or KEX downgraded due to detected hybrid PQ (`ml_kem`, `crypto/mlkem`). |
| `NONE` | Inventory only | 0 | `AES-256`, `ChaCha20-Poly1305`, `SHA-256/384/512`, `Keccak-256`, and hybrid TLS PASS (`X25519MLKEM768`). |

- **Coverage Guardrail:** If 0 supported production files are analyzed, `pqc-audit` reports **`Grade: Not assessed`** rather than awarding an A.
- **Test Isolation:** Files under `test/`, `tests/`, `fixtures/`, `*.t.sol`, `*_test.go`, `*.test.ts`, etc. are inventoried in the CBOM with `scope: "excluded"`, **0 penalty**, and **no SARIF alerts**.

---

## Quick Start (GitHub Actions)

```yaml
name: PQC Readiness Audit

on:
  push:
    branches: [main]
  pull_request:

permissions:
  contents: read
  security-events: write
  pull-requests: write

jobs:
  pqc-audit:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
      - uses: lamaaguilar9-web/pqc-audit@v0.2.0
        with:
          path: "."
          fail-on-grade: "none" # optional: B, C, D, E, F
```

---

## Local CLI Usage

```bash
pip install -r requirements.txt
pip install -e .
pqc-audit scan . --cbom cbom.json --sarif results.sarif --comment pr-comment.md
```

Run the test suite:

```bash
python -m unittest discover -s tests -v
# or with pytest:
pytest -v
```

---

## Supported Rule Matrix (v0.2.0 — 29 Rules)

- **Solidity:** `PQC-SOL-001` (`ecrecover` & precompile `0x01`), `PQC-SOL-002` (OZ/Solady `ECDSA.recover`/`tryRecover`/`*Calldata`), `PQC-SOL-003` (`SignatureChecker` conditional ERC-1271/7913), `PQC-SOL-004` (`P256` / `secp256r1` / RIP-7212 `0x100`), `PQC-SOL-005` (`RSA` PKCS#1 v1.5), `PQC-SOL-006` (`WebAuthn` P-256 passkey verification), `PQC-SOL-007` (`EIP712` / `_hashTypedDataV4` typed-data signing domains).
- **Rust / Solana / Cosmos:** `PQC-RS-001` (`k256`, `p256`, `secp256k1`, `solana_program::secp256k1_recover`, CosmWasm), `PQC-RS-002` (`ed25519_dalek`, `solana_sdk::Keypair`, `ed25519_program`), `PQC-RS-003` (`rsa` OAEP/sign), `PQC-RS-004` (`x25519_dalek`, `ecdh`, `ring::agreement` with `hybrid-detected` downgrade).
- **TypeScript / JavaScript:** `PQC-JS-001` (`node:crypto`/WebCrypto RSA), `PQC-JS-002` (`node:crypto`/WebCrypto EC/Ed25519/ECDH/X25519), `PQC-JS-003` (`ethers`/`viem`), `PQC-JS-004` (`@noble/secp256k1`, `@noble/ed25519`, `@noble/curves`).
- **Python (full Python `ast`):** `PQC-PY-001` (`cryptography`/PyCryptodome RSA), `PQC-PY-002` (`cryptography.hazmat` EC/Ed25519/X25519/DH), `PQC-PY-003` (`eth_account`/`eth_keys`), `PQC-PY-004` (`ecdsa`).
- **Go:** `PQC-GO-001` (`crypto/rsa`), `PQC-GO-002` (`crypto/ecdsa`/`elliptic`/`ecdh` with `crypto/mlkem` hybrid downgrade), `PQC-GO-003` (`crypto/ed25519`/`x/crypto/curve25519`), `PQC-GO-004` (`go-ethereum/crypto` + `ecies`).
- **Infra / TLS Configs:** `PQC-INF-001` (Nginx), `PQC-INF-002` (OpenSSL `.cnf`), `PQC-INF-003` (Envoy YAML/JSON), `PQC-INF-004` (Terraform AWS/Cloudflare TLS policies).
- **Zero-Penalty Inventory:** `PQC-INV-001` (`AES-256`, `ChaCha20-Poly1305`), `PQC-INV-002` (`SHA-256/384/512`, `Keccak-256`).

---

## Live Endpoint Verification

Static code scanning detects configured primitives, not live server TLS negotiation. To test whether your live HTTPS endpoints actually negotiate `X25519MLKEM768`, visit [Sentinel Fleet](https://sentinelfleet.tech).
