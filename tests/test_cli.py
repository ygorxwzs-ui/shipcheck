import json
import os
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
CLI = ROOT / "shipcheck_cli.py"
SUMMARY = ROOT / "scripts" / "summary.py"
MCP = ROOT / "scripts" / "mcp_server.py"
BASE_ENV = {**os.environ, "PYTHONIOENCODING": "utf-8"}


def run_cli(*args, env=None):
    return subprocess.run(
        [sys.executable, str(CLI), *args],
        capture_output=True, text=True, encoding="utf-8", env=env or BASE_ENV,
    )


def write_files(directory, files):
    for name, content in files.items():
        path = Path(directory) / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(content, encoding="utf-8")


class TestCli(unittest.TestCase):
    def test_missing_target_fails_without_clean_result(self):
        with tempfile.TemporaryDirectory() as d:
            missing = str(Path(d) / "missing")
            for arguments in ((missing, "--json"), ("scan", d, missing, "--json", "--fail-on", "crit")):
                with self.subTest(arguments=arguments):
                    result = run_cli(*arguments)
                    self.assertEqual(result.returncode, 2)
                    self.assertIn(missing, result.stderr)
                    self.assertEqual(result.stdout, "")

    def test_git_history_without_repository_fails(self):
        with tempfile.TemporaryDirectory() as d:
            result = run_cli("scan", d, "--json", "--git-history")
            self.assertEqual(result.returncode, 2)
            self.assertIn("git history scan failed", result.stderr)
            self.assertEqual(result.stdout, "")

    def test_scan_json_and_fail_on_threshold(self):
        with tempfile.TemporaryDirectory() as d:
            write_files(d, {"src/client.ts": "export const k = 'sk_live_abcdefgh12345678';"})
            ok = run_cli(d, "--json")
            self.assertEqual(ok.returncode, 0, ok.stderr)
            findings = json.loads(ok.stdout)
            self.assertIn("stripe-live-key", {f["rule"] for f in findings})

            gated = run_cli("scan", d, "--json", "--fail-on", "crit")
            self.assertEqual(gated.returncode, 1)
            self.assertIn("stripe-live-key", {f["rule"] for f in json.loads(gated.stdout)})

            ungated = run_cli("scan", d, "--fail-on", "none")
            self.assertEqual(ungated.returncode, 0)

    def test_fail_on_ignores_findings_below_threshold(self):
        with tempfile.TemporaryDirectory() as d:
            write_files(d, {"src/api.ts": "fetch('http://localhost:3000/api')"})
            crit_only = run_cli("scan", d, "--json", "--fail-on", "crit")
            self.assertEqual(crit_only.returncode, 0)
            self.assertTrue(json.loads(crit_only.stdout))

            warn = run_cli("scan", d, "--json", "--fail-on", "warn")
            self.assertEqual(warn.returncode, 1)

    def test_report_subcommand(self):
        with tempfile.TemporaryDirectory() as d:
            path = Path(d) / "findings.json"
            path.write_text(json.dumps([{
                "file": "src/a.ts", "line": 1, "category": "segredo", "rule": "stripe-live-key",
                "severity": "crit", "message": "key in client",
            }]), encoding="utf-8")
            report = run_cli("report", str(path))
            self.assertEqual(report.returncode, 1)
            self.assertIn("NO-SHIP", report.stdout)
            self.assertIn("Cobertura (coverage ledger)", report.stdout)

    def test_report_rejects_empty_invalid_and_missing_input(self):
        with tempfile.TemporaryDirectory() as d:
            cases = {
                "empty.json": "",
                "invalid.json": "{",
                "wrong-shape.json": "{}",
                "missing-fields.json": "[{}]",
            }
            write_files(d, cases)
            for name in (*cases, "missing.json"):
                with self.subTest(name=name):
                    result = run_cli("report", str(Path(d) / name))
                    self.assertEqual(result.returncode, 2)
                    self.assertIn("cannot read findings", result.stderr)
                    self.assertNotIn("Traceback", result.stderr)


class TestSummary(unittest.TestCase):
    def test_invalid_findings_rejected_by_all_consumers(self):
        from scripts import mcp_server
        valid = {"file": "app.ts", "line": 0, "category": "deps", "rule": "test",
                 "severity": "warn", "message": "check"}
        for change in ({"severity": "typo"}, {"line": True}, {"line": -1}, {"file": " "},
                       {"category": []}, {"message": None}, {"rule": ""}):
            with self.subTest(change=change), tempfile.TemporaryDirectory() as d:
                findings = [valid, {**valid, **change}]
                path = Path(d) / "findings.json"
                path.write_text(json.dumps(findings), encoding="utf-8")
                report = run_cli("report", str(path))
                summary, markdown, outputs = self.run_summary(findings)
                mcp = mcp_server.call_tool("shipcheck_report", {"findings": findings})
                self.assertEqual((report.returncode, summary.returncode), (2, 2))
                self.assertEqual((report.stdout, markdown, outputs), ("", "", ""))
                self.assertTrue(mcp["isError"])
                self.assertIn("finding 2", mcp["content"][0]["text"])

    def run_summary(self, findings, *flags):
        with tempfile.TemporaryDirectory() as d:
            findings_path = Path(d) / "findings.json"
            findings_path.write_text(json.dumps(findings), encoding="utf-8")
            summary_path = Path(d) / "summary.md"
            output_path = Path(d) / "output.txt"
            env = dict(BASE_ENV, GITHUB_STEP_SUMMARY=str(summary_path), GITHUB_OUTPUT=str(output_path))
            env.pop("GH_TOKEN", None)
            env.pop("GITHUB_TOKEN", None)
            result = subprocess.run(
                [sys.executable, str(SUMMARY), str(findings_path), *flags],
                capture_output=True, text=True, encoding="utf-8", env=env,
            )
            summary = summary_path.read_text(encoding="utf-8") if summary_path.exists() else ""
            outputs = output_path.read_text(encoding="utf-8") if output_path.exists() else ""
            return result, summary, outputs

    def test_critical_fails_and_writes_summary_and_outputs(self):
        findings = [{
            "file": "src/a.ts", "line": 3, "category": "segredo", "rule": "stripe-live-key",
            "severity": "crit", "message": "key in client",
        }]
        result, summary, outputs = self.run_summary(findings, "--fail-on", "crit")
        self.assertEqual(result.returncode, 1)
        self.assertIn("NO-SHIP", result.stdout)
        self.assertIn("<!-- shipcheck-action -->", summary)
        self.assertIn("src/a.ts:3", summary)
        self.assertIn("findings=1", outputs)
        self.assertIn("critical=1", outputs)

    def test_warning_only_respects_threshold(self):
        findings = [{
            "file": "src/api.ts", "line": 2, "category": "http", "rule": "hardcoded-localhost",
            "severity": "warn", "message": "localhost",
        }]
        crit, _, _ = self.run_summary(findings, "--fail-on", "crit")
        self.assertEqual(crit.returncode, 0)
        self.assertIn("REVIEW", crit.stdout)
        warn, _, _ = self.run_summary(findings, "--fail-on", "warn")
        self.assertEqual(warn.returncode, 1)
        none, _, _ = self.run_summary(findings, "--fail-on", "none")
        self.assertEqual(none.returncode, 0)

    def test_clean_run_and_comment_without_token_is_safe(self):
        result, summary, outputs = self.run_summary([], "--fail-on", "crit", "--comment")
        self.assertEqual(result.returncode, 0)
        self.assertIn("No critical or warning signals found", result.stdout)
        self.assertIn("findings=0", outputs)
        self.assertNotIn("commented on PR", result.stderr)

    def test_unreadable_input_exits_2(self):
        with tempfile.TemporaryDirectory() as d:
            result = subprocess.run(
                [sys.executable, str(SUMMARY), str(Path(d) / "missing.json")],
                capture_output=True, text=True, encoding="utf-8", env=BASE_ENV,
            )
            self.assertEqual(result.returncode, 2)

    def test_empty_input_is_an_error_not_a_clean_scan(self):
        with tempfile.TemporaryDirectory() as d:
            findings_path = Path(d) / "empty.json"
            findings_path.write_text("", encoding="utf-8")
            result = subprocess.run(
                [sys.executable, str(SUMMARY), str(findings_path)],
                capture_output=True, text=True, encoding="utf-8", env=BASE_ENV,
            )
            self.assertEqual(result.returncode, 2)
            self.assertIn("cannot read findings", result.stderr)
            self.assertNotIn("No critical or warning", result.stdout)

    def test_malformed_finding_is_not_reported_as_clean(self):
        for finding in (None, {}, {"severity": "typo"}, {"severity": []}, {"severity": {}}):
            with self.subTest(finding=finding):
                result, summary, outputs = self.run_summary([finding], "--fail-on", "crit")
                self.assertEqual(result.returncode, 2)
                self.assertIn("cannot read findings", result.stderr)
                self.assertEqual(summary, "")
                self.assertEqual(outputs, "")


class TestMcpServer(unittest.TestCase):
    def call_server(self, messages, raw_lines=()):
        lines = [json.dumps(m) for m in messages] + list(raw_lines)
        payload = ("\n".join(lines) + "\n").encode("utf-8")
        result = subprocess.run(
            [sys.executable, str(MCP)], input=payload, capture_output=True, timeout=30,
        )
        self.assertEqual(result.returncode, 0, result.stderr.decode("utf-8", "replace"))
        return [json.loads(line) for line in result.stdout.decode("utf-8").splitlines() if line.strip()]

    def test_initialize_list_scan_and_report(self):
        with tempfile.TemporaryDirectory() as d:
            write_files(d, {
                "src/client.ts": "export const k = 'sk_live_abcdefgh12345678';",
                "examples/sample.ts": "export const k = 'sk_live_ZYXWVUTS98765432';",
            })
            responses = self.call_server([
                {"jsonrpc": "2.0", "id": 1, "method": "initialize",
                 "params": {"protocolVersion": "2025-06-18", "capabilities": {},
                            "clientInfo": {"name": "test", "version": "1"}}},
                {"jsonrpc": "2.0", "method": "notifications/initialized"},
                {"jsonrpc": "2.0", "id": 2, "method": "tools/list"},
                {"jsonrpc": "2.0", "id": 3, "method": "tools/call",
                 "params": {"name": "shipcheck_scan", "arguments": {"path": d}}},
                {"jsonrpc": "2.0", "id": 4, "method": "tools/call",
                 "params": {"name": "shipcheck_scan",
                            "arguments": {"path": d, "includeFixtures": True}}},
                {"jsonrpc": "2.0", "id": 5, "method": "tools/call",
                 "params": {"name": "shipcheck_report", "arguments": {"findings": [{
                     "file": "src/client.ts", "line": 1, "category": "segredo",
                     "rule": "stripe-live-key", "severity": "crit", "message": "key",
                 }]}}},
                {"jsonrpc": "2.0", "id": 6, "method": "ping"},
                {"jsonrpc": "2.0", "id": 7, "method": "tools/call",
                 "params": {"name": "shipcheck_scan", "arguments": {"path": str(Path(d) / "nope")}}},
                {"jsonrpc": "2.0", "id": 8, "method": "tools/call",
                 "params": {"name": "no_such_tool", "arguments": {}}},
                {"jsonrpc": "2.0", "id": 9, "method": "unknown/method"},
                {"jsonrpc": "2.0", "id": 10, "method": "initialize",
                 "params": {"protocolVersion": "1999-01-01"}},
            ])
            self.assertEqual([r["id"] for r in responses], [1, 2, 3, 4, 5, 6, 7, 8, 9, 10])
            by_id = {r["id"]: r for r in responses}
            self.assertEqual(by_id[1]["result"]["protocolVersion"], "2025-06-18")
            self.assertEqual(by_id[10]["result"]["protocolVersion"], "2025-06-18")
            self.assertEqual({t["name"] for t in by_id[2]["result"]["tools"]},
                             {"shipcheck_scan", "shipcheck_report"})

            default_scan = by_id[3]["result"]
            self.assertFalse(default_scan["isError"])
            default_rules = {f["rule"] for f in default_scan["structuredContent"]["findings"]}
            self.assertIn("stripe-live-key", default_rules)
            self.assertEqual(default_scan["structuredContent"]["counts"]["crit"], 1)

            fixture_scan = by_id[4]["result"]
            fixture_rules = [f["rule"] for f in fixture_scan["structuredContent"]["findings"]]
            self.assertEqual(fixture_rules.count("stripe-live-key"), 2)

            report = by_id[5]["result"]
            self.assertFalse(report["isError"])
            self.assertIn("NO-SHIP", report["structuredContent"]["markdown"])
            self.assertTrue(report["structuredContent"]["hasCritical"])
            self.assertEqual(by_id[6]["result"], {})
            self.assertTrue(by_id[7]["result"]["isError"])
            self.assertTrue(by_id[8]["result"]["isError"])
            self.assertEqual(by_id[9]["error"]["code"], -32601)

    def test_parse_error_and_invalid_request(self):
        responses = self.call_server(
            [{"jsonrpc": "2.0", "id": 1, "method": "ping"}],
            raw_lines=["not json", json.dumps({"jsonrpc": "1.0", "id": 2, "method": "ping"})],
        )
        self.assertEqual(responses[0]["result"], {})
        self.assertEqual(responses[1]["error"]["code"], -32700)
        self.assertEqual(responses[2]["error"]["code"], -32600)

    def test_invalid_arguments_do_not_stop_server(self):
        responses = self.call_server([
            {"jsonrpc": "2.0", "id": 1, "method": "tools/call",
             "params": {"name": "shipcheck_scan", "arguments": "invalid"}},
            {"jsonrpc": "2.0", "id": 2, "method": "tools/call",
             "params": {"name": "shipcheck_scan", "arguments": {"path": ".", "gitHistory": "false"}}},
            {"jsonrpc": "2.0", "id": 3, "method": "ping"},
        ])
        self.assertTrue(responses[0]["result"]["isError"])
        self.assertTrue(responses[1]["result"]["isError"])
        self.assertEqual(responses[2]["result"], {})


if __name__ == "__main__":
    unittest.main()
