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


if __name__ == "__main__":
    unittest.main()
