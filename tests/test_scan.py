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


if __name__ == "__main__":
    unittest.main()
