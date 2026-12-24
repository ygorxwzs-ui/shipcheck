import json
import os
import contextlib
import io
import subprocess
import sys
import tempfile
import threading
import unittest
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path
from unittest.mock import patch

ROOT = Path(__file__).resolve().parent.parent
SCRIPT = ROOT / "scripts" / "scan.py"


def scan_dir(files: dict):
    with tempfile.TemporaryDirectory() as d:
        for name, content in files.items():
            p = Path(d) / name
            p.parent.mkdir(parents=True, exist_ok=True)
            p.write_text(content, encoding="utf-8")
        r = subprocess.run([sys.executable, str(SCRIPT), d, "--json"],
                           capture_output=True, text=True)
        return json.loads(r.stdout)


def rules(findings):
    return {f["rule"] for f in findings}


class TestScan(unittest.TestCase):
    def test_external_link_stops_scan_before_reading(self):
        from scripts import scan, mcp_server
        with tempfile.TemporaryDirectory() as d:
            root = Path(d) / "app"
            root.mkdir()
            outside = Path(d) / "outside.py"
            outside.write_text("print(1)", encoding="utf-8")
            link = root / "linked.py"
            try:
                link.symlink_to(outside)
            except OSError as exc:
                self.skipTest(f"symlink unavailable: {exc}")
            with patch.object(Path, "read_text", side_effect=AssertionError("read outside root")):
                for target in (root, link):
                    with self.assertRaisesRegex(OSError, "link"):
                        scan.scan(target)
                    result = mcp_server.call_tool("shipcheck_scan", {"path": str(target)})
                    self.assertTrue(result["isError"])

    def test_excluded_directory_is_not_traversed(self):
        from scripts import scan
        with tempfile.TemporaryDirectory() as d:
            root = Path(d)
            (root / "node_modules").mkdir()
            (root / "src.py").touch()
            with patch.object(Path, "iterdir", autospec=True, side_effect=Path.iterdir) as walk:
                self.assertEqual(list(scan.iter_files(root, False)), [root / "src.py"])
                walk.assert_called_once_with(root)

    def test_detects_secret_in_client_code(self):
        out = scan_dir({"src/client.ts": "export const k = 'sk_live_abcdefgh12345678';"})
        self.assertIn("stripe-live-key", rules(out))

    def test_env_file_committed_is_critical(self):
        out = scan_dir({".env": "API_KEY=x\n", "src/index.ts": "console.log(1)"})
        crit = [f for f in out if f["rule"] == "env-committed"]
        self.assertTrue(crit and crit[0]["severity"] == "crit")

    def test_webhook_without_signature_verification(self):
        out = scan_dir({"src/api/webhook.ts": "export async function POST(req){ return Response.json({ok:true}) }"})
        self.assertIn("webhook-no-signature", rules(out))

    def test_webhook_with_verification_passes(self):
        body = "import Stripe from 'stripe'; stripe.webhooks.constructEvent(raw, sig, secret);"
        out = scan_dir({"src/api/webhook.ts": body})
        self.assertNotIn("webhook-no-signature", rules(out))

    def test_clean_project_has_no_critical(self):
        out = scan_dir({
            "src/index.ts": "const url = process.env.DATABASE_URL;",
            ".env.example": "DATABASE_URL=\n",
            "package.json": "{}",
            "package-lock.json": "{}",
        })
        self.assertEqual([f for f in out if f["severity"] == "crit"], [])

    def test_hardcoded_localhost_warns(self):
        out = scan_dir({"src/api.ts": "fetch('http://localhost:5432/db')"})
        self.assertIn("hardcoded-localhost", rules(out))


class TestScanV2(unittest.TestCase):
    def test_tls_disabled_and_hardcoded_password_are_critical(self):
        out = scan_dir({"src/config.ts": "export const password = 'senha-super-secreta-123';\n"
                                          "const agent = { rejectUnauthorized: false };"})
        found = rules(out)
        self.assertIn("hardcoded-password", found)
        self.assertIn("tls-verification-off", found)

    def test_env_referenced_but_not_in_example_warns(self):
        out = scan_dir({
            "src/index.ts": "const u = process.env.DATABASE_URL; const k = process.env.API_BASE_URL;",
            ".env.example": "DATABASE_URL=\n",
        })
        msgs = " ".join(f["message"] for f in out if f["rule"] == "env-undocumented")
        self.assertIn("API_BASE_URL", msgs)
        self.assertNotIn("DATABASE_URL:", msgs)

    def test_examples_fixture_is_skipped_by_default(self):
        # fixtures do próprio repo-alvo não poluem o scan padrão
        with tempfile.TemporaryDirectory() as d:
            p = Path(d) / "examples" / "bad.ts"
            p.parent.mkdir(parents=True)
            p.write_text("export const k = 'sk_live_abcdefgh12345678';", encoding="utf-8")
            r = subprocess.run([sys.executable, str(SCRIPT), d, "--json"],
                               capture_output=True, text=True)
            self.assertNotIn("stripe-live-key", {f["rule"] for f in json.loads(r.stdout)})

    def test_vulnerable_example_fixture_triggers_expected_rules(self):
        target = ROOT / "examples" / "vulnerable-app"
        r = subprocess.run([sys.executable, str(SCRIPT), str(target), "--json"],
                           capture_output=True, text=True)
        found = {f["rule"] for f in json.loads(r.stdout)}
        for expected in ("env-committed", "stripe-live-key", "service-role-client",
                         "hardcoded-localhost", "public-secret-env", "sql-concat",
                         "webhook-no-signature", "hardcoded-password",
                         "tls-verification-off", "env-undocumented", "lockfile-missing"):
            self.assertIn(expected, found)


class TestReport(unittest.TestCase):
    def _report(self, findings):
        return subprocess.run([sys.executable, str(ROOT / "scripts" / "report.py"), "-"],
                              input=json.dumps(findings), capture_output=True, text=True)

    def test_report_no_ship_on_critical(self):
        r = self._report([{"file": "a.ts", "line": 1, "category": "segredo",
                           "rule": "stripe-live-key", "severity": "crit", "message": "x"}])
        self.assertEqual(r.returncode, 1)
        self.assertIn("NO-SHIP", r.stdout)

    def test_report_ship_pending_when_clean(self):
        r = self._report([])
        self.assertEqual(r.returncode, 0)
        self.assertIn("AGUARDANDO VERIFICAÇÕES", r.stdout)
        self.assertNotIn("SHIP (pendente", r.stdout)


class TestScanV3(unittest.TestCase):
    def test_new_rules_tls_eval_and_cors_reflect(self):
        out = scan_dir({"src/a.py": "import requests\nrequests.get(u, verify=False)\n",
                        "src/b.ts": "cors({origin: true})\nconst x = eval(input);"})
        found = rules(out)
        self.assertIn("tls-verification-off", found)
        self.assertIn("code-exec", found)
        self.assertIn("cors-reflect-origin", found)

    def test_suppression_comment_skips_line(self):
        out = scan_dir({"src/a.ts": "const k = 'sk_live_abcdefgh12345678'; // shipcheck:allow fixture publica de teste"})
        self.assertNotIn("stripe-live-key", rules(out))


class TestProbes(unittest.TestCase):
    def _probes(self):
        import importlib.util
        spec = importlib.util.spec_from_file_location("probes", ROOT / "scripts" / "probes.py")
        mod = importlib.util.module_from_spec(spec); spec.loader.exec_module(mod)
        return mod

    def test_classifiers(self):
        p = self._probes()
        self.assertTrue(p.classify_anon(200, b'[{"id":1}]').startswith("EXPOSTO"))
        self.assertTrue(p.classify_anon(403, b"").startswith("RECUSADO"))
        self.assertTrue(p.classify_anon(200, b"[]\n").startswith("SEM LINHAS"))
        self.assertTrue(p.classify_anon(200, b"{}").startswith("INCONCLUSIVO"))
        self.assertTrue(p.classify_anon(200, b"<html>").startswith("INCONCLUSIVO"))
        self.assertTrue(p.classify_idor(200, 200).startswith("INCONCLUSIVO"))
        self.assertTrue(p.classify_idor(200, 404).startswith("RECUSADO"))
        self.assertTrue(p.classify_webhook(401).startswith("RECUSADO"))
        self.assertTrue(p.classify_webhook(400).startswith("INCONCLUSIVO"))
        self.assertTrue(p.classify_webhook(200).startswith("SUSPEITO"))

    def test_probes_require_ownership_flag(self):
        r = subprocess.run([sys.executable, str(ROOT / "scripts" / "probes.py"), "anon-get",
                            "--url", "http://127.0.0.1:9/x", "--apikey", "k"],
                           capture_output=True, text=True)
        self.assertEqual(r.returncode, 2)
        self.assertIn("confirm-ownership", r.stderr)

    def test_ownership_flag_after_subcommand_is_accepted(self):
        r = subprocess.run([sys.executable, str(ROOT / "scripts" / "probes.py"), "anon-get",
                            "--url", "http://127.0.0.1:9/x", "--apikey", "k", "--confirm-ownership"],
                           capture_output=True, text=True, timeout=30)
        self.assertNotEqual(r.returncode, 2)
        self.assertNotIn("unrecognized arguments", r.stderr)

    def test_all_probe_commands_accept_ownership_flag(self):
        p = self._probes()
        commands = [
            ["anon-get", "--url", "http://localhost/", "--apikey", "test"],
            ["idor", "--base", "http://localhost", "--path", "/{id}",
             "--id-do-a", "1", "--token-a", "a", "--token-b", "b"],
            ["webhook-forge", "--url", "http://localhost/", "--payload", "{}"],
        ]
        for command in commands:
            for args in (["--confirm-ownership", *command], [*command, "--confirm-ownership"]):
                with self.subTest(args=args), patch.object(p, "_request", return_value=(403, b"")):
                    with contextlib.redirect_stdout(io.StringIO()):
                        self.assertEqual(p.main(args), 0)

    def test_truncated_anon_response_is_inconclusive(self):
        p = self._probes()
        self.assertTrue(p.classify_anon(200, b"[]" + b" " * p.MAX_RESPONSE_BYTES).startswith("INCONCLUSIVO"))

    def test_anon_probe_against_local_http_server(self):
        class Handler(BaseHTTPRequestHandler):
            def do_GET(self):
                self.send_response(200)
                self.end_headers()
                self.wfile.write(b"[]\n")

            def log_message(self, *args):
                pass

        server = HTTPServer(("127.0.0.1", 0), Handler)
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()
        try:
            r = subprocess.run(
                [sys.executable, str(ROOT / "scripts" / "probes.py"), "anon-get",
                 "--url", f"http://127.0.0.1:{server.server_port}/", "--apikey", "test-key",
                 "--confirm-ownership"],
                capture_output=True, text=True, encoding="utf-8", timeout=30,
                env={**os.environ, "PYTHONIOENCODING": "utf-8"},
            )
            self.assertEqual(r.returncode, 0, r.stderr)
            self.assertIn("SEM LINHAS", r.stdout)
        finally:
            server.shutdown()
            thread.join(timeout=5)
            server.server_close()

    def test_probe_does_not_forward_credentials_on_redirect(self):
        p = self._probes()
        requests = []

        class Handler(BaseHTTPRequestHandler):
            def do_GET(self):
                requests.append(self.path)
                if self.path == "/redirect":
                    self.send_response(302)
                    self.send_header("Location", f"http://127.0.0.1:{self.server.server_port}/destination")
                else:
                    self.send_response(200)
                self.end_headers()

            def log_message(self, *args):
                pass

        server = HTTPServer(("127.0.0.1", 0), Handler)
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()
        try:
            status, _ = p._request(f"http://127.0.0.1:{server.server_port}/redirect",
                                   headers={"Authorization": "Bearer test-only"})
            self.assertEqual(status, 302)
            self.assertEqual(requests, ["/redirect"])
        finally:
            server.shutdown()
            thread.join(timeout=5)
            server.server_close()


class TestV14(unittest.TestCase):
    def test_sarif_locations_are_relative_encoded_and_honest(self):
        with tempfile.TemporaryDirectory() as d:
            root = Path(d)
            (root / ".git").mkdir()
            src = root / "src"
            src.mkdir()
            (src / "a #%.ts").write_text("\nconst k='sk_live_abcdefgh12345678';", encoding="utf-8")
            (src / ".env").touch()
            result = subprocess.run([sys.executable, str(SCRIPT), str(src), "--sarif"],
                                    capture_output=True, text=True, check=True)
            self.assertNotIn(root.name, result.stdout)
            locations = {r["ruleId"]: r["locations"][0]["physicalLocation"]
                         for r in json.loads(result.stdout)["runs"][0]["results"]}
            self.assertEqual(locations["stripe-live-key"]["artifactLocation"]["uri"], "src/a%20%23%25.ts")
            self.assertEqual(locations["stripe-live-key"]["region"]["startLine"], 2)
            self.assertEqual(locations["env-committed"], {"artifactLocation": {"uri": "src/.env"}})

    def test_sarif_history_does_not_invent_a_file(self):
        from scripts import scan
        finding = {"file": "git-history", "line": 0, "severity": "crit",
                   "category": "segredo", "rule": "private-key", "message": "history"}
        result = scan.to_sarif([finding])["runs"][0]["results"][0]
        self.assertNotIn("locations", result)

    def test_live_strict_reports_partial_coverage_without_losing_findings(self):
        from scripts import live_check as live
        from unittest.mock import MagicMock
        opener = MagicMock()

        def response(body):
            r = MagicMock(status=200)
            r.__enter__.return_value = r
            r.headers.get_all.return_value = []
            r.read.side_effect = io.BytesIO(body).read
            return r

        opener.open.side_effect = [response(b"x" * 8000), TimeoutError(), response(b"x" * 8001)]
        out = io.StringIO()
        with patch.object(live.urllib.request, "build_opener", return_value=opener), \
                patch.object(live, "PROBE_PATHS", ["/first", "/last"]), contextlib.redirect_stdout(out):
            code = live.main(["https://example.invalid", "--confirm-ownership", "--strict", "--json"])
        self.assertEqual(code, 2)
        findings = json.loads(out.getvalue())
        self.assertIn("missing-header", rules(findings))
        coverage = [f for f in findings if f["category"] == "coverage"]
        self.assertEqual([f["rule"] for f in coverage], ["request-failed", "response-truncated"])
        self.assertIn("/first", coverage[0]["message"])
        self.assertIn("/last", coverage[1]["message"])

    def test_live_strict_distinguishes_info_warning_and_incomplete(self):
        from scripts import live_check as live
        headers = dict.fromkeys(("content-security-policy", "strict-transport-security",
                                "x-content-type-options", "referrer-policy"), "present")
        for status, expected in ((200, 0), (404, 0), (302, 2), (503, 2), (429, 2)):
            with self.subTest(status=status), patch.object(live, "PROBE_PATHS", ["/actuator/health"]), \
                    patch.object(live, "_get", side_effect=[(200, headers, [], "", False),
                                                           (status, {}, [], "", False)]), \
                    contextlib.redirect_stdout(io.StringIO()):
                self.assertEqual(live.main(["https://example.invalid", "--confirm-ownership", "--strict"]), expected)
        with patch.object(live, "PROBE_PATHS", []), patch.object(live, "_get", return_value=(200, {}, [], "", False)), \
                contextlib.redirect_stdout(io.StringIO()):
            self.assertEqual(live.main(["https://example.invalid", "--confirm-ownership", "--strict"]), 1)

    def test_sarif_output_shape(self):
        with tempfile.TemporaryDirectory() as d:
            p = Path(d) / "a.ts"; p.write_text("const k='sk_live_abcdefgh12345678';", encoding="utf-8")
            r = subprocess.run([sys.executable, str(SCRIPT), d, "--sarif"],
                               capture_output=True, text=True)
            sarif = json.loads(r.stdout)
            self.assertEqual(sarif["version"], "2.1.0")
            run = sarif["runs"][0]
            self.assertEqual(run["tool"]["driver"]["name"], "shipcheck-scan")
            self.assertTrue(run["results"])
            self.assertEqual(run["results"][0]["level"], "error")

    def test_live_classifiers(self):
        import importlib.util
        spec = importlib.util.spec_from_file_location("live", ROOT / "scripts" / "live_check.py")
        live = importlib.util.module_from_spec(spec); spec.loader.exec_module(live)
        missing = live.classify_headers({}, True)
        self.assertTrue(any("Content-Security-Policy" in m for m in missing))
        self.assertTrue(any("HSTS" in m for m in missing))
        self.assertEqual(live.classify_headers(
            {"content-security-policy": "x", "strict-transport-security": "y",
             "x-content-type-options": "nosniff", "referrer-policy": "no-referrer"}, True), [])
        self.assertEqual(live.classify_exposure("/.env", 200, "API_KEY=x")[1], "segredo")
        self.assertIsNone(live.classify_exposure("/.env", 404, ""))
        self.assertEqual(live.classify_exposure("/.env", 302, "")[2], "redirect-unverified")
        cookies = live.classify_cookies(["sid=abc; HttpOnly"], True)
        self.assertTrue(any("Secure" in c for c in cookies))
        cookies = live.classify_cookies(["secure_session=abc; HttpOnly; SameSite=Lax"], True)
        self.assertTrue(any("Secure" in c for c in cookies))
        self.assertEqual(live.classify_cookies(["sid=abc; secure; httponly; samesite=Lax"], True), [])

    def test_report_includes_coverage_ledger(self):
        r = subprocess.run([sys.executable, str(ROOT / "scripts" / "report.py"), "-"],
                           input="[]", capture_output=True, text=True)
        self.assertIn("Cobertura (coverage ledger)", r.stdout)
        self.assertIn("Runtime NÃO executado", r.stdout)


class TestScanV5(unittest.TestCase):
    def test_lockfiles_do_not_cross_projects(self):
        out = scan_dir({
            "package.json": '{"dependencies":{"react":"1"}}',
            "package-lock.json": '{"packages":{}}',
            "api/package.json": '{"dependencies":{"vue":"1"}}',
            "api/package-lock.json": '{"packages":{"node_modules/react":{}}}',
            "tools/package.json": '{}',
        })
        missing = [Path(f["file"]).parent.name for f in out if f["rule"] == "dep-not-in-lockfile"]
        self.assertEqual(len(missing), 2)
        self.assertIn("api", missing)
        self.assertIn("lockfile-unverified", rules(out))

    def test_workspace_dependencies_use_their_own_importer(self):
        out = scan_dir({
            "package.json": '{"workspaces":["apps/*"]}',
            "apps/a/package.json": '{"dependencies":{"react":"1","vue":"1"}}',
            "package-lock.json": json.dumps({"packages": {
                "": {}, "apps/a": {"dependencies": {"vue": "1"}},
                "apps/b": {"dependencies": {"react": "1"}}, "node_modules/react": {}, "node_modules/vue": {},
            }}),
        })
        mismatch = [f for f in out if f["rule"] == "dep-not-in-lockfile"]
        self.assertEqual(len(mismatch), 1)
        self.assertIn("'react'", mismatch[0]["message"])
        self.assertNotIn("lockfile-missing", rules(out))

    def test_unverified_lockfiles_are_explicit(self):
        for files in ({"package-lock.json": "invalid"}, {"yarn.lock": "", "pnpm-lock.yaml": ""},
                      {"package-lock.json": "[]"}, {"package-lock.json": '{"packages":null}'}):
            with self.subTest(files=files):
                out = scan_dir({"package.json": '{"dependencies":{"a":"1"}}', **files})
                self.assertIn("lockfile-unverified", rules(out))
                self.assertNotIn("dep-not-in-lockfile", rules(out))

    def test_child_lockfile_does_not_cover_parent(self):
        out = scan_dir({"package.json": "{}", "app/package-lock.json": "{}"})
        self.assertIn("lockfile-missing", rules(out))

    def test_ssrf_sink_and_weak_hashing(self):
        out = scan_dir({"src/a.py": "import requests, hashlib\nrequests.get(f'https://x/{url}')\nh = hashlib.md5(password.encode()).hexdigest()"})
        found = rules(out)
        self.assertIn("ssrf-sink", found)
        self.assertIn("weak-password-hash", found)

    def test_csrf_heuristic_flags_cookie_post_without_token(self):
        flagged = scan_dir({"src/a.ts": "app.post('/x', handler); const c = document.cookie;"})
        self.assertIn("csrf-missing-token", rules(flagged))
        clean = scan_dir({"src/a.ts": "app.post('/x', handler); // csrf token + SameSite cookie"})
        self.assertNotIn("csrf-missing-token", rules(clean))

    def test_dep_not_in_lockfile_flagged(self):
        out = scan_dir({
            "package.json": '{"dependencies": {"left-pad": "1.0.0", "pakote-inventado": "1.0.0"}}',
            "package-lock.json": '{"packages": {"node_modules/left-pad": {}}}',
        })
        msgs = " ".join(f["message"] for f in out if f["rule"] == "dep-not-in-lockfile")
        self.assertIn("pakote-inventado", msgs)
        self.assertNotIn("'left-pad'", msgs)

    def test_non_js_lockfile_does_not_produce_js_dependency_claim(self):
        out = scan_dir({"package.json": '{"dependencies":{"react":"1"}}', "uv.lock": ""})
        self.assertNotIn("dep-not-in-lockfile", rules(out))
        self.assertIn("lockfile-missing", rules(out))

    def test_dependency_name_must_not_match_substring(self):
        out = scan_dir({
            "package.json": '{"dependencies":{"react":"1"}}',
            "package-lock.json": '{"packages":{"node_modules/react-dom":{}}}',
        })
        self.assertIn("dep-not-in-lockfile", rules(out))

    def test_git_history_secret_detected(self):
        import subprocess as sp
        if not _which_git():
            self.skipTest("git não disponível")
        with tempfile.TemporaryDirectory() as d:
            run = lambda *a: sp.run(a, cwd=d, capture_output=True, text=True, check=True)
            run("git", "init", "-q")
            run("git", "config", "user.email", "t@t.t"); run("git", "config", "user.name", "t")
            Path(d, "cfg.py").write_text("admin_password = 'supersecret123'\neval(user_input)\n"
                                         "role = 'service_role'\n", encoding="utf-8")
            Path(d, "app").mkdir()
            other = Path(d, "app", "other.py")
            other.write_text("print('ok')", encoding="utf-8")
            run("git", "add", "-A"); run("git", "commit", "-qm", "one")
            Path(d, "cfg.py").unlink()
            run("git", "add", "-A"); run("git", "commit", "-qm", "two")
            r = sp.run([sys.executable, str(SCRIPT), d, "--git-history", "--json"],
                       capture_output=True, text=True)
            found = {f["rule"] for f in json.loads(r.stdout)}
            self.assertEqual(found, {"hardcoded-password"})
            from scripts import scan
            for target in (other, other.parent):
                with self.subTest(target=target):
                    self.assertEqual(scan.scan_git_history(target), [])

    def test_git_history_failure_is_not_clean(self):
        from scripts import scan
        with tempfile.TemporaryDirectory() as d:
            with patch("subprocess.run", side_effect=FileNotFoundError("git unavailable")):
                with self.assertRaises(OSError):
                    scan.scan_git_history(Path(d))


def _which_git():
    import shutil
    return shutil.which("git")


if __name__ == "__main__":
    unittest.main()
