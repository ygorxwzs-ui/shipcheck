import json
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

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
        self.assertIn("SHIP (pendente de runtime)", r.stdout)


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
        self.assertTrue(p.classify_anon(200, 120).startswith("EXPOSTO"))
        self.assertTrue(p.classify_anon(403, 10).startswith("FECHADO"))
        self.assertTrue(p.classify_anon(200, 2).startswith("FECHADO"))
        self.assertTrue(p.classify_idor(200, 200).startswith("EXPOSTO"))
        self.assertTrue(p.classify_idor(200, 404).startswith("FECHADO"))
        self.assertTrue(p.classify_webhook(401).startswith("FECHADO"))
        self.assertTrue(p.classify_webhook(200).startswith("SUSPEITO"))

    def test_probes_require_ownership_flag(self):
        r = subprocess.run([sys.executable, str(ROOT / "scripts" / "probes.py"), "anon-get",
                            "--url", "http://127.0.0.1:9/x", "--apikey", "k"],
                           capture_output=True, text=True)
        self.assertEqual(r.returncode, 2)
        self.assertIn("confirm-ownership", r.stderr)


class TestV14(unittest.TestCase):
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
        cookies = live.classify_cookies(["sid=abc; HttpOnly"], True)
        self.assertTrue(any("Secure" in c for c in cookies))

    def test_report_includes_coverage_ledger(self):
        r = subprocess.run([sys.executable, str(ROOT / "scripts" / "report.py"), "-"],
                           input="[]", capture_output=True, text=True)
        self.assertIn("Cobertura (coverage ledger)", r.stdout)
        self.assertIn("Runtime NÃO executado", r.stdout)


class TestScanV5(unittest.TestCase):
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

    def test_git_history_secret_detected(self):
        import subprocess as sp
        if not _which_git():
            self.skipTest("git não disponível")
        with tempfile.TemporaryDirectory() as d:
            run = lambda *a: sp.run(a, cwd=d, capture_output=True, text=True, check=True)
            run("git", "init", "-q")
            run("git", "config", "user.email", "t@t.t"); run("git", "config", "user.name", "t")
            Path(d, "cfg.py").write_text("admin_password = 'supersecret123'\n", encoding="utf-8")
            run("git", "add", "-A"); run("git", "commit", "-qm", "one")
            Path(d, "cfg.py").unlink()
            run("git", "add", "-A"); run("git", "commit", "-qm", "two")
            r = sp.run([sys.executable, str(SCRIPT), d, "--git-history", "--json"],
                       capture_output=True, text=True)
            found = {f["rule"] for f in json.loads(r.stdout)}
            self.assertIn("hardcoded-password", found)


def _which_git():
    import shutil
    return shutil.which("git")


if __name__ == "__main__":
    unittest.main()
