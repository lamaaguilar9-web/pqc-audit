"""Artifact validation tests: CycloneDX 1.6 CBOM, SARIF 2.1.0, PR comment, and byte-determinism."""

import json
import re
import tempfile
import unittest
from pathlib import Path

from pqc_audit.cbom import build_cbom, dumps_cbom
from pqc_audit.cli import scan_repository
from pqc_audit.comment import COMMENT_MARKER, render_pr_comment
from pqc_audit.sarif import build_sarif, dumps_sarif

UUID_URN_RE = re.compile(r"^urn:uuid:[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$")
VALID_PRIMITIVES = {
    "drbg", "mac", "block-cipher", "stream-cipher", "signature",
    "hash", "pke", "xof", "kdf", "key-agree", "kem", "ae", "combiner", "other", "unknown",
}


class TestArtifactsAndDeterminism(unittest.TestCase):
    def _make_sample_repo(self, root: Path) -> None:
        (root / "src").mkdir()
        (root / "test").mkdir()
        (root / "nginx").mkdir()
        (root / "src" / "Vault.sol").write_text(
            "contract Vault {\n"
            "  function f(bytes32 h, uint8 v, bytes32 r, bytes32 s) external pure returns (address) {\n"
            "    bytes32 d = keccak256(abi.encodePacked(h));\n"
            "    return ecrecover(d, v, r, s);\n"
            "  }\n"
            "}\n",
            encoding="utf-8",
        )
        (root / "test" / "Vault.t.sol").write_text(
            "contract VaultTest { function t(bytes32 h, uint8 v, bytes32 r, bytes32 s) external { ecrecover(h,v,r,s); } }\n",
            encoding="utf-8",
        )
        (root / "nginx" / "tls.conf").write_text(
            "server {\n  listen 443 ssl;\n  ssl_protocols TLSv1.3;\n  ssl_ecdh_curve X25519:prime256v1;\n}\n",
            encoding="utf-8",
        )

    def test_cbom_sarif_comment_and_byte_determinism(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            self._make_sample_repo(root)

            r1 = scan_repository(root)
            r2 = scan_repository(root)

            # Byte-identical determinism
            self.assertEqual(dumps_cbom(r1), dumps_cbom(r2))
            self.assertEqual(dumps_sarif(r1), dumps_sarif(r2))
            self.assertEqual(render_pr_comment(r1), render_pr_comment(r2))

            # CycloneDX 1.6 structural invariants
            cbom = build_cbom(r1)
            self.assertEqual(cbom["bomFormat"], "CycloneDX")
            self.assertEqual(cbom["specVersion"], "1.6")
            self.assertIsInstance(cbom["version"], int)
            self.assertRegex(cbom["serialNumber"], UUID_URN_RE)
            self.assertIn("components", cbom["metadata"]["tools"])

            refs = [c["bom-ref"] for c in cbom["components"]]
            self.assertEqual(len(refs), len(set(refs)), "Duplicate bom-ref detected")
            ref_set = set(refs)

            for c in cbom["components"]:
                self.assertEqual(c["type"], "cryptographic-asset")
                cp = c["cryptoProperties"]
                self.assertIn(cp["assetType"], {"algorithm", "protocol"})
                if cp["assetType"] == "algorithm":
                    self.assertIn(cp["algorithmProperties"]["primitive"], VALID_PRIMITIVES)
                if cp["assetType"] == "protocol":
                    for ref in cp["protocolProperties"].get("cryptoRefArray", []):
                        self.assertIn(ref, ref_set, f"Dangling cryptoRefArray ref: {ref}")
                for prop in c.get("properties", []):
                    self.assertIsInstance(prop["value"], str)

            # SARIF 2.1.0: production actionable only (no test-only, no keccak256 inventory)
            sarif = build_sarif(r1)
            self.assertEqual(sarif["version"], "2.1.0")
            results = sarif["runs"][0]["results"]
            rule_ids = {res["ruleId"] for res in results}
            self.assertEqual(rule_ids, {"PQC-SOL-001", "PQC-INF-001"})
            for res in results:
                self.assertIn("threat_model", res["properties"])
                self.assertIn("exposure_state", res["properties"])
                self.assertNotIn("test/", res["locations"][0]["physicalLocation"]["artifactLocation"]["uri"])

            # PR comment marker + Sentinel Fleet footer
            md = render_pr_comment(r1)
            self.assertTrue(md.startswith(COMMENT_MARKER))
            self.assertIn("sentinelfleet.tech", md)
            self.assertIn("HNDL", md)
            self.assertIn("FORGERY_AT_CRQC", md)


if __name__ == "__main__":
    unittest.main()
