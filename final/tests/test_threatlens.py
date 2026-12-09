"""Unit tests for the ThreatLens core library. No network access or API keys needed.

Run from the final/ directory:  python -m unittest discover -s tests -v
"""

import os
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from threatlens import intel, logparse, response  # noqa: E402


class LogParseTests(unittest.TestCase):
    def test_ssh_counts_each_attempt_once(self):
        result = logparse.analyze_ssh_log("sample_logs/auth.log")
        top = result["top_attackers"][0]
        self.assertEqual(top["ip"], "203.0.113.45")
        self.assertEqual(top["failed_attempts"], 18)
        self.assertTrue(top["brute_force"])
        self.assertIn("root", top["usernames_tried"])

    def test_ssh_flags_success_after_failures(self):
        result = logparse.analyze_ssh_log("sample_logs/auth.log")
        self.assertEqual(result["suspicious_successes"], [{"user": "deploy", "ip": "192.0.2.77"}])

    def test_access_log_detects_attacks_and_scanners(self):
        result = logparse.analyze_access_log("sample_logs/access.log")
        by_ip = {c["ip"]: c for c in result["suspicious_clients"]}
        self.assertEqual(by_ip["192.0.2.150"]["scanner_agent"], "sqlmap")
        self.assertEqual(by_ip["192.0.2.150"]["attack_types"]["sql_injection"], 3)
        self.assertIn("path_traversal", by_ip["203.0.113.99"]["attack_types"])
        self.assertNotIn("198.51.100.10", by_ip)
        self.assertEqual(result["unparsed_lines"], 1)

    def test_path_traversal_is_blocked(self):
        with self.assertRaises(ValueError):
            logparse.resolve_log_path("../../etc/passwd")
        with self.assertRaises(ValueError):
            logparse.resolve_log_path("sample_logs/../../../etc/hostname")

    def test_extra_log_dir_from_environment(self):
        with tempfile.TemporaryDirectory() as folder:
            log = Path(folder) / "vm_auth.log"
            log.write_text("x sshd[1]: Failed password for root from 8.8.8.8 port 2222 ssh2\n")
            with mock.patch.dict(os.environ, {"THREATLENS_LOG_DIRS": folder}):
                self.assertEqual(logparse.extract_public_ips(str(log)), ["8.8.8.8"])

    def test_public_ip_check(self):
        self.assertTrue(logparse.is_public_ip("8.8.8.8"))
        self.assertFalse(logparse.is_public_ip("10.0.0.1"))
        self.assertFalse(logparse.is_public_ip("not-an-ip"))


class IntelTests(unittest.TestCase):
    def setUp(self):
        for lookup in (intel.shodan_internetdb, intel.greynoise_community, intel.abuseipdb_check, intel.otx_ip_reputation):
            lookup.cache_clear()

    def test_private_ip_is_never_sent(self):
        with mock.patch.object(intel, "_get_json") as fake:
            result = intel.enrich_ip("192.168.1.10")
        self.assertIn("error", result)
        fake.assert_not_called()

    def test_missing_key_is_reported_not_raised(self):
        with mock.patch.dict(os.environ, {}, clear=True):
            self.assertIn("ABUSEIPDB_API_KEY", intel.abuseipdb_check("8.8.8.8")["error"])

    def test_shodan_parsing(self):
        body = {"ports": [22, 80], "hostnames": ["a.example"], "tags": ["cloud"], "vulns": ["CVE-2023-1", "CVE-2023-2"]}
        with mock.patch.object(intel, "_get_json", return_value=(200, body)):
            result = intel.shodan_internetdb("8.8.4.4")
        self.assertEqual(result["vuln_count"], 2)
        self.assertEqual(result["ports"], [22, 80])

    def test_abuseipdb_parsing(self):
        body = {"data": {"abuseConfidenceScore": 100, "totalReports": 512, "countryCode": "NL", "isTor": False}}
        with mock.patch.dict(os.environ, {"ABUSEIPDB_API_KEY": "test"}), \
                mock.patch.object(intel, "_get_json", return_value=(200, body)):
            result = intel.abuseipdb_check("1.2.3.4")
        self.assertEqual(result["abuse_confidence"], 100)
        self.assertEqual(result["total_reports"], 512)

    def test_risk_score_blocks_known_attacker(self):
        data = {
            "abuseipdb": {"abuse_confidence": 100},
            "greynoise": {"noise": True, "classification": "malicious"},
            "otx": {"pulse_count": 4},
            "shodan_internetdb": {"vuln_count": 0},
        }
        result = intel.risk_score(data, failed_logins=18)
        self.assertEqual(result["verdict"], "block")
        self.assertEqual(result["score"], 97)

    def test_risk_score_caps_benign_service(self):
        data = {"abuseipdb": {"abuse_confidence": 90}, "greynoise": {"riot": True, "classification": "benign", "name": "Google"}}
        result = intel.risk_score(data, failed_logins=10)
        self.assertLessEqual(result["score"], 20)
        self.assertEqual(result["verdict"], "ignore")


class ResponseTests(unittest.TestCase):
    def test_block_rules_reject_private_and_invalid(self):
        result = response.generate_block_rules(["1.2.3.4", "10.0.0.5", "nope", "1.2.3.4"], "ufw")
        self.assertEqual(result["commands"], ["sudo ufw insert 1 deny from 1.2.3.4 comment 'ThreatLens'"])
        self.assertEqual(len(result["rejected"]), 2)

    def test_block_rules_ipv6_iptables(self):
        result = response.generate_block_rules(["2001:4860:4860::8888"], "iptables")
        self.assertTrue(result["commands"][0].startswith("sudo ip6tables"))

    def test_unknown_firewall(self):
        self.assertIn("error", response.generate_block_rules(["1.2.3.4"], "windows"))

    def test_fail2ban_validation(self):
        self.assertIn("maxretry = 3", response.generate_fail2ban_jail(3, 10, 24)["config"])
        self.assertIn("error", response.generate_fail2ban_jail(0, 10, 24))

    def test_sshd_audit_uses_defaults_and_first_value(self):
        with tempfile.TemporaryDirectory() as folder:
            config = Path(folder) / "sshd_config"
            config.write_text("PermitRootLogin yes\nPermitRootLogin no\nPasswordAuthentication no\n")
            result = response.audit_sshd_config(str(config))
        issues = {i["option"]: i["current"] for i in result["issues"]}
        self.assertEqual(issues["permitrootlogin"], "yes")
        self.assertNotIn("passwordauthentication", issues)
        self.assertEqual(issues["maxauthtries"], "6")

    def test_sshd_audit_rejects_other_files(self):
        self.assertIn("error", response.audit_sshd_config("/etc/passwd"))

    def test_save_report_sanitizes_filename(self):
        with tempfile.TemporaryDirectory() as folder, mock.patch.object(response, "REPORTS_DIR", Path(folder) / "reports"), \
                mock.patch.object(response, "BASE_DIR", Path(folder)):
            result = response.save_report("../../evil name!", "body")
            saved = Path(folder) / result["saved_to"]
            self.assertTrue(saved.is_file())
            self.assertEqual(saved.parent.name, "reports")
            self.assertTrue(saved.name.endswith("evil-name.md"))


if __name__ == "__main__":
    unittest.main()
