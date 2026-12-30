"""Detection tests: positive hits, negative/false-positive guards, and hybrid downgrades."""

import textwrap
import unittest

from pqc_audit.detect_code import scan_code_file


class TestCodeDetection(unittest.TestCase):
    def test_solidity_positive_and_negative_guards(self):
        sol = textwrap.dedent("""
            // ecrecover(h, v, r, s) inside comment must NOT match
            import {ECDSA} from "@openzeppelin/contracts/utils/cryptography/ECDSA.sol";
            import {SignatureChecker} from "@openzeppelin/contracts/utils/cryptography/SignatureChecker.sol";

            contract Vault {
                function verify(bytes32 h, uint8 v, bytes32 r, bytes32 s, bytes memory sig, address signer) external view returns (address, bool) {
                    bytes32 d = keccak256(abi.encodePacked(h));
                    address a = ecrecover(d, v, r, s);
                    address b = ECDSA.recover(d, sig);
                    bool ok = SignatureChecker.isValidSignatureNow(signer, d, sig);
                    return (a == b ? a : address(0), ok);
                }
            }
        """)
        findings, notes = scan_code_file("src/Vault.sol", "solidity", sol, test_only=False)
        self.assertEqual(notes, [])
        rule_ids = [f.rule_id for f in findings]
        self.assertIn("PQC-SOL-001", rule_ids)
        self.assertIn("PQC-SOL-002", rule_ids)
        self.assertIn("PQC-SOL-003", rule_ids)
        self.assertIn("PQC-INV-002", rule_ids)
        self.assertTrue(all(f.line > 2 for f in findings))
        sc = [f for f in findings if f.rule_id == "PQC-SOL-003"][0]
        self.assertEqual(sc.exposure_class, "SIG-MED")
        self.assertTrue(sc.conditional)

    def test_solidity_shadowed_ecrecover_ignored(self):
        sol = textwrap.dedent("""
            contract Custom {
                function ecrecover(bytes32 h) public pure returns (address) { return address(0); }
                function callIt(bytes32 h) public pure returns (address) { return ecrecover(h); }
            }
        """)
        findings, _ = scan_code_file("src/Custom.sol", "solidity", sol, test_only=False)
        self.assertEqual([f for f in findings if f.rule_id == "PQC-SOL-001"], [])

    def test_rust_ecdh_and_hybrid_downgrade(self):
        rs_plain = textwrap.dedent("""
            use x25519_dalek::EphemeralSecret;
            use solana_sdk::signer::keypair::Keypair;
            use curve25519_dalek::ristretto::RistrettoPoint; // must NOT trigger Ed25519
        """)
        findings, _ = scan_code_file("src/kex.rs", "rust", rs_plain, test_only=False)
        kex = [f for f in findings if f.rule_id == "PQC-RS-004"]
        self.assertEqual(len(kex), 1)
        self.assertEqual(kex[0].exposure_class, "KEX-CRIT")
        self.assertEqual(kex[0].threat_model, "HNDL")

        rs_hybrid = textwrap.dedent("""
            use x25519_dalek::EphemeralSecret;
            use ml_kem::MlKem768;
        """)
        findings_h, _ = scan_code_file("src/hybrid.rs", "rust", rs_hybrid, test_only=False)
        kex_h = [f for f in findings_h if f.rule_id == "PQC-RS-004"]
        self.assertEqual(len(kex_h), 1)
        self.assertEqual(kex_h[0].exposure_class, "SIG-MED")
        self.assertTrue(kex_h[0].hybrid_detected)

    def test_python_ast_provenance_and_oaep_hndl(self):
        py = textwrap.dedent("""
            from cryptography.hazmat.primitives.asymmetric import rsa as crypto_rsa
            from cryptography.hazmat.primitives.asymmetric import padding
            from eth_account import Account as EthAcct
            import hashlib

            # rsa.generate_private_key() in comment must be ignored
            key = crypto_rsa.generate_private_key(public_exponent=65537, key_size=2048)
            pad = padding.OAEP
            acct = EthAcct.create()
            h = hashlib.sha256(b"hello")
        """)
        findings, notes = scan_code_file("app/auth.py", "python", py, test_only=False)
        self.assertEqual(notes, [])
        by_rule = {f.rule_id: f for f in findings}
        self.assertIn("PQC-PY-001", by_rule)
        self.assertEqual(by_rule["PQC-PY-001"].exposure_class, "KEX-CRIT")
        self.assertEqual(by_rule["PQC-PY-001"].threat_model, "HNDL")
        self.assertIn("PQC-PY-003", by_rule)
        self.assertIn("PQC-INV-002", by_rule)
        self.assertEqual(by_rule["PQC-INV-002"].exposure_class, "NONE")

    def test_python_unimported_account_does_not_match(self):
        py = textwrap.dedent("""
            class Account:
                @staticmethod
                def create():
                    return None
            Account.create()
        """)
        findings, _ = scan_code_file("app/orm.py", "python", py, test_only=False)
        self.assertEqual(findings, [])

    def test_javascript_import_provenance_and_noble(self):
        ts = textwrap.dedent("""
            import * as c from "node:crypto";
            import { verifyMessage } from "ethers";
            import { getSharedSecret } from "@noble/secp256k1";

            c.generateKeyPairSync("rsa", { modulusLength: 2048 });
            c.createECDH("prime256v1");
            c.createCipheriv("aes-256-gcm", key, iv);
            verifyMessage("hi", sig);
            getSharedSecret(priv, pub);
        """)
        findings, _ = scan_code_file("src/signer.ts", "javascript", ts, test_only=False)
        rules = {f.rule_id for f in findings}
        self.assertEqual(rules, {"PQC-JS-001", "PQC-JS-002", "PQC-JS-003", "PQC-JS-004", "PQC-INV-001"})

    def test_go_geth_vs_keccak_and_mlkem_hybrid(self):
        go = textwrap.dedent("""
            package main
            import (
                ethcrypto "github.com/ethereum/go-ethereum/crypto"
                "crypto/ecdh"
                "crypto/mlkem"
            )
            func f(h, s []byte) {
                _ = ethcrypto.Keccak256(h)
                _, _ = ethcrypto.Ecrecover(h, s)
                _ = ecdh.X25519()
                _ = mlkem.EncapsulationKeySize768
            }
        """)
        findings, _ = scan_code_file("cmd/node.go", "go", go, test_only=False)
        by_rule = {f.rule_id: f for f in findings}
        self.assertIn("PQC-GO-004", by_rule)
        self.assertIn("PQC-INV-002", by_rule)
        self.assertIn("PQC-GO-002", by_rule)
        self.assertTrue(by_rule["PQC-GO-002"].hybrid_detected)
        self.assertEqual(by_rule["PQC-GO-002"].exposure_class, "SIG-MED")

    def test_solidity_oz_cryptography_libraries_and_relative_imports(self):
        # 1. library ECDSA itself using builtin ecrecover(...) must be SIG-HIGH (not skipped)
        ecdsa_lib = textwrap.dedent("""
            pragma solidity ^0.8.20;
            library ECDSA {
                function tryRecover(bytes32 hash, uint8 v, bytes32 r, bytes32 s) internal pure returns (address) {
                    return ecrecover(hash, v, r, s);
                }
            }
        """)
        f_ecdsa, _ = scan_code_file("contracts/utils/cryptography/ECDSA.sol", "solidity", ecdsa_lib, test_only=False)
        sol1 = [f for f in f_ecdsa if f.rule_id == "PQC-SOL-001"]
        self.assertEqual(len(sol1), 1)
        self.assertEqual(sol1[0].exposure_class, "SIG-HIGH")
        self.assertEqual(sol1[0].threat_model, "FORGERY_AT_CRQC")

        # 2. SignatureChecker.sol with relative import "./ECDSA.sol" and tryRecoverCalldata -> SIG-HIGH
        sig_checker_lib = textwrap.dedent("""
            pragma solidity ^0.8.20;
            import {ECDSA} from "./ECDSA.sol";
            library SignatureChecker {
                function isValidSignatureNowCalldata(address signer, bytes32 hash, bytes calldata sig) internal view returns (bool) {
                    (address recovered, ECDSA.RecoverError err, ) = ECDSA.tryRecoverCalldata(hash, sig);
                    return err == ECDSA.RecoverError.NoError && recovered == signer;
                }
            }
        """)
        f_sc, _ = scan_code_file("contracts/utils/cryptography/SignatureChecker.sol", "solidity", sig_checker_lib, test_only=False)
        sol2 = [f for f in f_sc if f.rule_id == "PQC-SOL-002"]
        self.assertEqual(len(sol2), 1)
        self.assertEqual(sol2[0].exposure_class, "SIG-HIGH")
        self.assertEqual(sol2[0].threat_model, "FORGERY_AT_CRQC")

        # 3. P256, RSA, WebAuthn, and EIP712 libraries + callers via relative imports -> SIG-HIGH
        p256_lib = textwrap.dedent("""
            pragma solidity ^0.8.20;
            library P256 {
                function verify(bytes32 h, bytes32 r, bytes32 s, bytes32 qx, bytes32 qy) internal view returns (bool ok) {
                    assembly { ok := staticcall(gas(), 0x100, 0x00, 0xa0, 0x00, 0x20) }
                }
            }
        """)
        f_p256, _ = scan_code_file("contracts/utils/cryptography/P256.sol", "solidity", p256_lib, test_only=False)
        self.assertTrue(any(f.rule_id == "PQC-SOL-004" and f.exposure_class == "SIG-HIGH" for f in f_p256))

        rsa_lib = textwrap.dedent("""
            pragma solidity ^0.8.20;
            library RSA {
                function pkcs1Sha256(bytes32 digest, bytes memory s, bytes memory e, bytes memory n) internal view returns (bool) {
                    return s.length == n.length && digest != bytes32(0) && e.length > 0;
                }
            }
        """)
        f_rsa, _ = scan_code_file("contracts/utils/cryptography/RSA.sol", "solidity", rsa_lib, test_only=False)
        self.assertTrue(any(f.rule_id == "PQC-SOL-005" and f.exposure_class == "SIG-HIGH" for f in f_rsa))

        webauthn_caller = textwrap.dedent("""
            pragma solidity ^0.8.20;
            import {WebAuthn} from "../WebAuthn.sol";
            contract SignerWebAuthn {
                function check(bytes memory challenge, WebAuthn.WebAuthnAuth memory auth, bytes32 qx, bytes32 qy) external view returns (bool) {
                    return WebAuthn.verify(challenge, auth, qx, qy);
                }
            }
        """)
        f_wa, _ = scan_code_file("contracts/utils/cryptography/signers/SignerWebAuthn.sol", "solidity", webauthn_caller, test_only=False)
        self.assertTrue(any(f.rule_id == "PQC-SOL-006" and f.exposure_class == "SIG-HIGH" for f in f_wa))

        eip712_caller = textwrap.dedent("""
            pragma solidity ^0.8.20;
            import {EIP712} from "../../utils/cryptography/EIP712.sol";
            import {ECDSA} from "../../utils/cryptography/ECDSA.sol";
            abstract contract ERC20Permit is EIP712 {
                function permit(bytes32 structHash, bytes memory sig) internal view returns (address) {
                    bytes32 hash = _hashTypedDataV4(structHash);
                    return ECDSA.recover(hash, sig);
                }
            }
        """)
        f_712, _ = scan_code_file("contracts/token/ERC20/extensions/ERC20Permit.sol", "solidity", eip712_caller, test_only=False)
        rules_712 = {f.rule_id for f in f_712 if f.exposure_class == "SIG-HIGH"}
        self.assertIn("PQC-SOL-002", rules_712)
        self.assertIn("PQC-SOL-007", rules_712)

    def test_solidity_no_false_positives_on_comments_or_unused_imports(self):
        sol_clean = textwrap.dedent("""
            pragma solidity ^0.8.20;
            // ECDSA.recover(h, sig) and P256.verify(h, r, s, x, y) and RSA.pkcs1Sha256(d, s, e, n)
            /* WebAuthn.verify(c, auth, x, y) and _hashTypedDataV4(s) and EIP712 */
            import {ECDSA} from "./ECDSA.sol";
            import {P256} from "./P256.sol";
            import {RSA} from "./RSA.sol";
            import {WebAuthn} from "./WebAuthn.sol";
            import {EIP712} from "./EIP712.sol";
            import {SignatureChecker} from "./SignatureChecker.sol";

            contract SafeMathConsumer {
                uint256 public constant LIMIT = 0x100;
                function add(uint256 a, uint256 b) external pure returns (uint256) {
                    return a + b;
                }
            }
        """)
        findings, notes = scan_code_file("contracts/SafeMathConsumer.sol", "solidity", sol_clean, test_only=False)
        self.assertEqual(notes, [])
        self.assertEqual(findings, [])


if __name__ == "__main__":
    unittest.main()
