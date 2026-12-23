"""Unit tests for agent.py -- stdlib unittest only, no AWS account needed.

Run from the project root:  python3 -m unittest discover -v
"""

import io
import json
import sys
import unittest
import urllib.error
from contextlib import redirect_stderr, redirect_stdout
from pathlib import Path
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

import agent  # noqa: E402


def severities(findings):
    return [f.severity for f in findings]


class TestPublicS3(unittest.TestCase):
    def test_public_bucket_is_critical(self):
        findings = agent.check_public_s3(
            {"s3_buckets": [{"name": "b1", "public": True}]})
        self.assertEqual(len(findings), 1)
        self.assertEqual(findings[0].severity, "CRITICAL")
        self.assertEqual(findings[0].resource, "b1")

    def test_private_bucket_is_clean(self):
        self.assertEqual(agent.check_public_s3(
            {"s3_buckets": [{"name": "b1", "public": False}]}), [])


class TestOpenSecurityGroups(unittest.TestCase):
    def _sg(self, rule):
        return {"security_groups": [{"id": "sg-1", "name": "web", "ingress": [rule]}]}

    def test_open_ssh_is_critical(self):
        findings = agent.check_open_security_groups(self._sg(
            {"cidr": "0.0.0.0/0", "from_port": 22, "to_port": 22, "protocol": "tcp"}))
        self.assertEqual(severities(findings), ["CRITICAL"])
        self.assertIn("SSH", findings[0].title)

    def test_open_database_port_is_critical(self):
        findings = agent.check_open_security_groups(self._sg(
            {"cidr": "::/0", "from_port": 5432, "to_port": 5432, "protocol": "tcp"}))
        self.assertEqual(severities(findings), ["CRITICAL"])

    def test_all_traffic_is_critical(self):
        findings = agent.check_open_security_groups(self._sg(
            {"cidr": "0.0.0.0/0", "from_port": None, "to_port": None, "protocol": "-1"}))
        self.assertEqual(severities(findings), ["CRITICAL"])

    def test_open_https_is_low(self):
        findings = agent.check_open_security_groups(self._sg(
            {"cidr": "0.0.0.0/0", "from_port": 443, "to_port": 443, "protocol": "tcp"}))
        self.assertEqual(severities(findings), ["LOW"])

    def test_restricted_cidr_is_clean(self):
        findings = agent.check_open_security_groups(self._sg(
            {"cidr": "10.0.0.0/16", "from_port": 22, "to_port": 22, "protocol": "tcp"}))
        self.assertEqual(findings, [])


class TestUnencryptedEbs(unittest.TestCase):
    def test_unencrypted_is_high(self):
        findings = agent.check_unencrypted_ebs(
            {"ebs_volumes": [{"id": "vol-1", "encrypted": False}]})
        self.assertEqual(severities(findings), ["HIGH"])

    def test_encrypted_is_clean(self):
        self.assertEqual(agent.check_unencrypted_ebs(
            {"ebs_volumes": [{"id": "vol-1", "encrypted": True}]}), [])


class TestRootMfa(unittest.TestCase):
    def test_mfa_disabled_is_critical(self):
        findings = agent.check_root_mfa(
            {"account": {"alias": "demo", "root_mfa_enabled": False}})
        self.assertEqual(severities(findings), ["CRITICAL"])

    def test_mfa_enabled_is_clean(self):
        self.assertEqual(agent.check_root_mfa(
            {"account": {"alias": "demo", "root_mfa_enabled": True}}), [])

    def test_unknown_mfa_stays_silent(self):
        self.assertEqual(agent.check_root_mfa({"account": {}}), [])


class TestIdleAndOversized(unittest.TestCase):
    def _instance(self, cpu, state="running", monthly=100.0):
        return {"ec2_instances": [{
            "id": "i-1", "name": "box", "type": "m5.large", "state": state,
            "avg_cpu_percent_7d": cpu, "monthly_cost_usd": monthly}]}

    def test_idle_instance_flagged_with_full_waste(self):
        findings = agent.check_idle_and_oversized(self._instance(2.0))
        self.assertEqual(findings[0].check, "idle_ec2_instance")
        self.assertEqual(findings[0].estimated_monthly_waste_usd, 100.0)

    def test_oversized_instance_flagged_with_half_waste(self):
        findings = agent.check_idle_and_oversized(self._instance(10.0))
        self.assertEqual(findings[0].check, "oversized_ec2_instance")
        self.assertEqual(findings[0].estimated_monthly_waste_usd, 50.0)

    def test_healthy_and_stopped_and_unknown_are_clean(self):
        self.assertEqual(agent.check_idle_and_oversized(self._instance(60.0)), [])
        self.assertEqual(
            agent.check_idle_and_oversized(self._instance(0.0, state="stopped")), [])
        self.assertEqual(agent.check_idle_and_oversized(self._instance(None)), [])


class TestCostWaste(unittest.TestCase):
    def test_unattached_volume(self):
        findings = agent.check_cost_waste({"ebs_volumes": [{
            "id": "vol-1", "type": "gp3", "state": "available",
            "attached": False, "size_gb": 100, "monthly_cost_usd": 8.0}]})
        self.assertEqual([f.check for f in findings], ["unattached_ebs_volume"])
        self.assertEqual(findings[0].estimated_monthly_waste_usd, 8.0)

    def test_gp2_saving_is_twenty_percent(self):
        findings = agent.check_cost_waste({"ebs_volumes": [{
            "id": "vol-1", "type": "gp2", "state": "in-use",
            "attached": True, "size_gb": 100, "monthly_cost_usd": 10.0}]})
        self.assertEqual([f.check for f in findings], ["gp2_volume"])
        self.assertEqual(findings[0].estimated_monthly_waste_usd, 2.0)

    def test_unused_elastic_ip_and_old_snapshot(self):
        findings = agent.check_cost_waste({
            "elastic_ips": [{"id": "eip-1", "associated": False}],
            "snapshots": [{"id": "snap-1", "age_days": 400, "size_gb": 100},
                          {"id": "snap-2", "age_days": 10, "size_gb": 100}],
        })
        self.assertEqual({f.check for f in findings},
                         {"unused_elastic_ip", "old_snapshot"})


class TestScoringAndReport(unittest.TestCase):
    def test_empty_findings_score_zero_grade_a(self):
        summary = agent.summarise([])
        self.assertEqual(summary["risk_score"], 0)
        self.assertEqual(summary["grade"], "A")

    def test_risk_score_capped_at_100(self):
        findings = [agent.Finding("c", "r", "CRITICAL", "t", "e", "fix")] * 10
        self.assertEqual(agent.summarise(findings)["risk_score"], 100)
        self.assertEqual(agent.summarise(findings)["grade"], "F")

    def test_findings_sorted_most_severe_first(self):
        data = agent.load_sample_data()
        findings = agent.run_checks(data)
        ranks = [agent.SEVERITY_ORDER[f.severity] for f in findings]
        self.assertEqual(ranks, sorted(ranks))

    def test_every_finding_has_explanation_and_remediation(self):
        for finding in agent.run_checks(agent.load_sample_data()):
            self.assertTrue(finding.explanation.strip(), finding)
            self.assertTrue(finding.remediation.strip(), finding)


class TestSampleDataAndCli(unittest.TestCase):
    def test_sample_data_triggers_every_check_family(self):
        checks = {f.check for f in agent.run_checks(agent.load_sample_data())}
        self.assertTrue({
            "public_s3_bucket", "open_security_group", "unencrypted_ebs_volume",
            "root_mfa_disabled", "idle_ec2_instance", "oversized_ec2_instance",
            "unattached_ebs_volume", "gp2_volume", "unused_elastic_ip",
            "old_snapshot",
        }.issubset(checks))

    def test_demo_cli_text_mode(self):
        out = io.StringIO()
        with redirect_stdout(out):
            exit_code = agent.main(["--demo"])
        self.assertEqual(exit_code, 0)
        self.assertIn("AWS SECURITY & COST AGENT", out.getvalue())
        self.assertIn("CRITICAL", out.getvalue())

    def test_demo_cli_json_mode_is_valid_json(self):
        out = io.StringIO()
        with redirect_stdout(out):
            exit_code = agent.main(["--demo", "--json"])
        self.assertEqual(exit_code, 0)
        report = json.loads(out.getvalue())
        self.assertGreater(report["summary"]["total_findings"], 0)
        self.assertGreater(report["summary"]["estimated_monthly_waste_usd"], 0)

    def test_fail_on_critical_exit_code(self):
        with redirect_stdout(io.StringIO()):
            self.assertEqual(agent.main(["--demo", "--fail-on-critical"]), 1)

    def test_missing_data_file_errors_cleanly(self):
        with redirect_stderr(io.StringIO()):
            self.assertEqual(agent.main(["--data", "/nonexistent/nope.json"]), 2)

    def test_aws_mode_without_boto3_errors_cleanly(self):
        # Demo must work without boto3; --aws must fail with guidance, not a traceback.
        with patch.dict(sys.modules, {"boto3": None}):
            with self.assertRaises(RuntimeError) as ctx:
                agent.collect_from_aws()
        self.assertIn("pip install boto3", str(ctx.exception))


class TestOllamaFallback(unittest.TestCase):
    def test_unreachable_ollama_returns_none_not_exception(self):
        report = agent.build_report({}, [], "demo")
        with patch("urllib.request.urlopen",
                   side_effect=urllib.error.URLError("connection refused")):
            self.assertIsNone(agent.explain_with_ollama(report))

    def test_explain_flag_still_succeeds_without_ollama(self):
        out = io.StringIO()
        with patch.object(agent, "explain_with_ollama", return_value=None):
            with redirect_stdout(out):
                exit_code = agent.main(["--demo", "--explain"])
        self.assertEqual(exit_code, 0)
        self.assertIn("Ollama is not reachable", out.getvalue())


if __name__ == "__main__":
    unittest.main()
