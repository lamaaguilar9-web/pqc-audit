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


if __name__ == "__main__":
    unittest.main()
