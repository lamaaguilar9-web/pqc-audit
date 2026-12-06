"""Scoring rubric and coverage guardrail unit tests."""

import textwrap
import unittest

from pqc_audit.detect_code import scan_code_file
from pqc_audit.scoring import compute_score


class TestScoring(unittest.TestCase):
    def test_not_assessed_when_zero_prod_files(self):
        score = compute_score([], prod_files_scanned=0)
        self.assertFalse(score.assessed)
        self.assertIsNone(score.score)
        self.assertEqual(score.grade, "Not assessed")

    def test_symmetric_and_hash_inventory_zero_penalty(self):
        py = textwrap.dedent("""
            import hashlib
            from cryptography.hazmat.primitives.ciphers.aead import AESGCM
            h = hashlib.sha256(b"data")
            c = AESGCM(b"0" * 32)
        """)
        findings, _ = scan_code_file("src/hash_only.py", "python", py, test_only=False)
        score = compute_score(findings, prod_files_scanned=1)
        self.assertTrue(score.assessed)
        self.assertEqual(score.score, 100)
        self.assertEqual(score.grade, "A")
        self.assertEqual(score.inventory_count, 2)

    def test_test_only_findings_zero_penalty(self):
        sol = "contract T { function f(bytes32 h, uint8 v, bytes32 r, bytes32 s) external { ecrecover(h,v,r,s); } }"
        findings, _ = scan_code_file("test/Vault.t.sol", "solidity", sol, test_only=True)
        score = compute_score(findings, prod_files_scanned=1)
        self.assertEqual(score.score, 100)
        self.assertEqual(score.test_only_count, 1)


if __name__ == "__main__":
    unittest.main()
