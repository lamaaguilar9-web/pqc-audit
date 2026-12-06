"""Structured TLS/infra configuration parser tests."""

import unittest

from pqc_audit.detect_config import scan_config_file


class TestConfigDetection(unittest.TestCase):
    def test_nginx_classical_vs_hybrid_vs_auto(self):
        classical = """
        server {
            listen 443 ssl;
            ssl_protocols TLSv1.2;
            ssl_ecdh_curve X25519:prime256v1;
        }
        """
        findings, notes = scan_config_file("nginx/site.conf", "nginx", classical, test_only=False)
        self.assertEqual(notes, [])
        self.assertEqual(len(findings), 2)
        self.assertTrue(all(f.exposure_class == "CFG-HIGH" for f in findings))

        hybrid = """
        server {
            listen 443 ssl;
            ssl_protocols TLSv1.3;
            ssl_ecdh_curve X25519MLKEM768:X25519:prime256v1;
        }
        """
        findings_h, _ = scan_config_file("nginx/pq.conf", "nginx", hybrid, test_only=False)
        self.assertEqual(len(findings_h), 1)
        self.assertEqual(findings_h[0].exposure_class, "NONE")
        self.assertTrue(findings_h[0].hybrid_detected)

        auto_cfg = """
        server {
            listen 443 ssl;
            ssl_ecdh_curve auto;
        }
        """
        findings_a, notes_a = scan_config_file("nginx/auto.conf", "nginx", auto_cfg, test_only=False)
        self.assertEqual(findings_a, [])
        self.assertEqual(len(notes_a), 1)
        self.assertEqual(notes_a[0].reason, "unknown_tls_default")

    def test_openssl_conf(self):
        cnf = """
        [system_default_sect]
        Groups = X25519:P-256
        """
        findings, _ = scan_config_file("openssl.cnf", "openssl", cnf, test_only=False)
        self.assertEqual(len(findings), 1)
        self.assertEqual(findings[0].exposure_class, "CFG-HIGH")

    def test_envoy_yaml(self):
        envoy = """
        static_resources:
          listeners:
            - filter_chains:
                - transport_socket:
                    typed_config:
                      "@type": type.googleapis.com/envoy.extensions.transport_sockets.tls.v3.DownstreamTlsContext
                      common_tls_context:
                        tls_params:
                          ecdh_curves:
                            - X25519
                            - P-256
        """
        findings, _ = scan_config_file("infra/envoy.yaml", "envoy", envoy, test_only=False)
        self.assertEqual(len(findings), 1)
        self.assertEqual(findings[0].exposure_class, "CFG-HIGH")

    def test_terraform_hcl_policies_and_unresolved_var(self):
        tf = """
        resource "aws_lb_listener" "https" {
          ssl_policy = "ELBSecurityPolicy-TLS13-1-2-2021-06"
        }
        resource "aws_lb_listener" "var_policy" {
          ssl_policy = var.tls_policy
        }
        resource "cloudflare_zone_settings_override" "cf" {
          settings {
            tls_1_3 = "off"
          }
        }
        """
        findings, notes = scan_config_file("infra/main.tf", "terraform", tf, test_only=False)
        self.assertEqual(len(findings), 2)
        self.assertTrue(all(f.exposure_class == "CFG-HIGH" for f in findings))
        self.assertEqual(len(notes), 1)
        self.assertEqual(notes[0].reason, "unresolved_variable")


if __name__ == "__main__":
    unittest.main()
